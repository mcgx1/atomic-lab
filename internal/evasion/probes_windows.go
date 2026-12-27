//go:build windows

package evasion

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	ntdll                          = windows.NewLazySystemDLL("ntdll.dll")
	procIsDebuggerPresent          = kernel32.NewProc("IsDebuggerPresent")
	procCheckRemoteDebuggerPresent = kernel32.NewProc("CheckRemoteDebuggerPresent")
	procNtQueryInformationProcess  = ntdll.NewProc("NtQueryInformationProcess")
)

var vmOUIs = []struct{ prefix, vendor string }{
	{"00:0c:29", "VMware"}, {"00:50:56", "VMware"}, {"00:05:69", "VMware"}, {"00:1c:14", "VMware"},
	{"08:00:27", "VirtualBox"}, {"0a:00:27", "VirtualBox"},
	{"00:15:5d", "Hyper-V"},
	{"52:54:00", "QEMU/KVM"}, {"00:16:3e", "Xen"},
	{"00:1c:42", "Parallels"},
}

func macVendor(mac string) string {
	m := strings.ToLower(strings.ReplaceAll(mac, "-", ":"))
	for _, o := range vmOUIs {
		if strings.HasPrefix(m, o.prefix) {
			return o.vendor
		}
	}
	return ""
}

func debuggerChecks() []Check {
	var out []Check
	if r, _, _ := procIsDebuggerPresent.Call(); r != 0 {
		out = append(out, Check{Category: "debugger", Name: "kernel32.IsDebuggerPresent", Detected: true, Detail: "debugger attached"})
	} else {
		out = append(out, Check{Category: "debugger", Name: "kernel32.IsDebuggerPresent"})
	}
	var present int32
	if r, _, _ := procCheckRemoteDebuggerPresent.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&present))); r != 0 && present != 0 {
		out = append(out, Check{Category: "debugger", Name: "kernel32.CheckRemoteDebuggerPresent", Detected: true, Detail: "remote debugger present"})
	} else {
		out = append(out, Check{Category: "debugger", Name: "kernel32.CheckRemoteDebuggerPresent"})
	}
	// ProcessDebugPort (7): non-zero means a debug port is attached.
	var debugPort uintptr
	status, _, _ := procNtQueryInformationProcess.Call(uintptr(windows.CurrentProcess()), 7, uintptr(unsafe.Pointer(&debugPort)), unsafe.Sizeof(debugPort), 0)
	if status == 0 && debugPort != 0 {
		out = append(out, Check{Category: "debugger", Name: "ntdll.ProcessDebugPort", Detected: true, Detail: fmt.Sprintf("debug port=%#x", debugPort)})
	} else {
		out = append(out, Check{Category: "debugger", Name: "ntdll.ProcessDebugPort"})
	}
	// ProcessDebugObjectHandle (0x1e): STATUS_SUCCESS plus a non-zero handle.
	var debugObject uintptr
	status, _, _ = procNtQueryInformationProcess.Call(uintptr(windows.CurrentProcess()), 0x1e, uintptr(unsafe.Pointer(&debugObject)), unsafe.Sizeof(debugObject), 0)
	if status == 0 && debugObject != 0 {
		out = append(out, Check{Category: "debugger", Name: "ntdll.ProcessDebugObjectHandle", Detected: true, Detail: fmt.Sprintf("debug object=%#x", debugObject)})
	} else {
		out = append(out, Check{Category: "debugger", Name: "ntdll.ProcessDebugObjectHandle"})
	}
	// ProcessDebugFlags (0x1f): 0 means "NoDebugInherit" is cleared => debugged.
	var flags uintptr
	status, _, _ = procNtQueryInformationProcess.Call(uintptr(windows.CurrentProcess()), 0x1f, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), 0)
	if status == 0 && flags == 0 {
		out = append(out, Check{Category: "debugger", Name: "ntdll.ProcessDebugFlags", Detected: true, Detail: "NoDebugInherit cleared"})
	} else {
		out = append(out, Check{Category: "debugger", Name: "ntdll.ProcessDebugFlags"})
	}
	return out
}

func regString(key registry.Key, name string) string {
	v, _, err := key.GetStringValue(name)
	if err != nil {
		return ""
	}
	return v
}

func vmChecks() []Check {
	var out []Check
	var evidence []string
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE); err == nil {
		vals := []string{regString(k, "SystemManufacturer"), regString(k, "SystemProductName"), regString(k, "BIOSVendor"), regString(k, "BaseBoardManufacturer")}
		k.Close()
		joined := strings.ToLower(strings.Join(vals, " | "))
		for _, needle := range []string{"vmware", "virtualbox", "qemu", "kvm", "xen", "bochs", "innotek", "parallels", "virtual machine"} {
			if strings.Contains(joined, needle) {
				evidence = append(evidence, "BIOS: "+strings.TrimSpace(strings.Join(vals, " / ")))
				break
			}
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Disk\Enum`, registry.QUERY_VALUE); err == nil {
		joined := strings.ToLower(strings.Join([]string{regString(k, "0"), regString(k, "1")}, " "))
		k.Close()
		for _, needle := range []string{"vmware", "vbox", "virtual", "qemu", "xen", "msft"} {
			if strings.Contains(joined, needle) {
				evidence = append(evidence, "Disk\\Enum contains "+needle)
				break
			}
		}
	}
	for _, svc := range []string{"VBoxGuest", "VBoxMouse", "VBoxService", "vmci", "vmhgfs", "vmmouse", "VMUSBArbService", "vmtools", "vm3dservice", "qemu-ga", "xenservice", "prl_tg"} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+svc, registry.QUERY_VALUE); err == nil {
			k.Close()
			evidence = append(evidence, "service "+svc)
			break
		}
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	for _, drv := range []string{"VBoxGuest.sys", "VBoxMouse.sys", "VBoxSF.sys", "vmhgfs.sys", "vmmouse.sys", "vmci.sys", "vmusbmouse.sys", "xenvbd.sys"} {
		if _, err := os.Stat(filepath.Join(root, "System32", "drivers", drv)); err == nil {
			evidence = append(evidence, "driver "+drv)
			break
		}
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if v := macVendor(ifc.HardwareAddr.String()); v != "" {
				evidence = append(evidence, fmt.Sprintf("MAC %s (%s)", ifc.HardwareAddr, v))
				break
			}
		}
	}
	out = append(out, Check{Category: "vm", Name: "windows.vm_artifacts", Detected: len(evidence) > 0, Detail: strings.Join(evidence, "; ")})
	return out
}

func sandboxChecks() []Check {
	var evidence []string
	for _, k := range []string{"USERNAME", "USERDOMAIN"} {
		if v := strings.ToLower(os.Getenv(k)); v != "" {
			for _, needle := range []string{"sandbox", "malware", "virus", "cuckoo", "analysis"} {
				if strings.Contains(v, needle) {
					evidence = append(evidence, k+"="+v)
				}
			}
		}
	}
	if h, err := os.Hostname(); err == nil {
		lh := strings.ToLower(h)
		for _, needle := range []string{"sandbox", "malware", "cuckoo", "analysis", "sandboxie"} {
			if strings.Contains(lh, needle) {
				evidence = append(evidence, "hostname="+h)
			}
		}
	}
	for _, p := range []string{`C:\Program Files\Sandboxie\Start.exe`, `C:\Program Files\Sandboxie-Plus\Start.exe`} {
		if _, err := os.Stat(p); err == nil {
			evidence = append(evidence, "file "+p)
		}
	}
	for _, kv := range os.Environ() {
		name := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		if strings.HasPrefix(name, "SANDBOX") || strings.HasPrefix(name, "SBIE") || strings.HasPrefix(name, "CUCKOO") {
			evidence = append(evidence, "env "+name)
		}
	}
	return []Check{{Category: "sandbox", Name: "windows.sandbox_artifacts", Detected: len(evidence) > 0, Detail: strings.Join(evidence, "; ")}}
}

func platformChecks() []Check {
	out := debuggerChecks()
	out = append(out, vmChecks()...)
	out = append(out, sandboxChecks()...)
	return out
}
