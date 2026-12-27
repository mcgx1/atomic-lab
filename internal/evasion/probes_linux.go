//go:build linux

package evasion

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var vmOUIsLinux = []struct{ prefix, vendor string }{
	{"00:0c:29", "VMware"}, {"00:50:56", "VMware"}, {"00:05:69", "VMware"}, {"00:1c:14", "VMware"},
	{"08:00:27", "VirtualBox"}, {"0a:00:27", "VirtualBox"},
	{"00:15:5d", "Hyper-V"},
	{"52:54:00", "QEMU/KVM"}, {"00:16:3e", "Xen"},
	{"00:1c:42", "Parallels"},
}

func macVendorLinux(mac string) string {
	m := strings.ToLower(mac)
	for _, o := range vmOUIsLinux {
		if strings.HasPrefix(m, o.prefix) {
			return o.vendor
		}
	}
	return ""
}

func readFileString(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func procStatusFields() (tracerPID, ppid int) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "TracerPid:") {
			tracerPID, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "TracerPid:")))
		} else if strings.HasPrefix(line, "PPid:") {
			ppid, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")))
		}
	}
	return
}

func platformChecks() []Check {
	var out []Check
	tracerPID, ppid := procStatusFields()
	out = append(out, Check{Category: "debugger", Name: "proc.TracerPid", Detected: tracerPID != 0, Detail: fmt.Sprintf("TracerPid=%d", tracerPID)})
	parent := ""
	if ppid > 0 {
		parent = readFileString(fmt.Sprintf("/proc/%d/comm", ppid))
	}
	isDebugParent := false
	for _, tool := range []string{"gdb", "lldb", "strace", "strace64", "rr", "frida", "frida-server", "ltrace"} {
		if strings.Contains(strings.ToLower(parent), tool) {
			isDebugParent = true
			break
		}
	}
	out = append(out, Check{Category: "debugger", Name: "proc.parent_tracer", Detected: isDebugParent, Detail: "parent comm=" + parent})
	maps := ""
	if data, err := os.ReadFile("/proc/self/maps"); err == nil {
		maps = strings.ToLower(string(data))
	}
	injected := ""
	for _, needle := range []string{"frida", "gadget", "libinject", "libsubstitute", "libcycript"} {
		if strings.Contains(maps, needle) {
			injected = needle
			break
		}
	}
	out = append(out, Check{Category: "debugger", Name: "proc.maps_injection", Detected: injected != "", Detail: injected})
	preload := strings.ToLower(os.Getenv("LD_PRELOAD"))
	out = append(out, Check{Category: "debugger", Name: "env.LD_PRELOAD", Detected: strings.Contains(preload, "frida") || strings.Contains(preload, "inject"), Detail: preload})

	// ---- VM / hypervisor artifacts ----
	var vmEvidence []string
	if cpu, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		cpuLower := strings.ToLower(string(cpu))
		if strings.Contains(cpuLower, " hypervisor") {
			vmEvidence = append(vmEvidence, "cpuinfo hypervisor flag")
		}
		for _, model := range []string{"qemu virtual cpu", "qemu virtual machine", "virtualbox", "vmware virtual", "microsoft hv", "xen hvm", "kvm virtual"} {
			if strings.Contains(cpuLower, model) {
				vmEvidence = append(vmEvidence, "cpu model "+model)
				break
			}
		}
	}
	for _, f := range []string{"/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/board_vendor", "/sys/class/dmi/id/bios_vendor", "/sys/class/dmi/id/chassis_vendor"} {
		v := strings.ToLower(readFileString(f))
		for _, needle := range []string{"qemu", "kvm", "vmware", "virtualbox", "vbox", "xen", "bochs", "innotek", "parallels", "virtual machine", "openstack", "bhyve"} {
			if strings.Contains(v, needle) {
				vmEvidence = append(vmEvidence, filepath.Base(f)+"="+v)
				break
			}
		}
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		vmEvidence = append(vmEvidence, "/.dockerenv")
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		vmEvidence = append(vmEvidence, "/run/.containerenv")
	}
	if cg := strings.ToLower(readFileString("/proc/1/cgroup")); cg != "" {
		for _, needle := range []string{"docker", "kubepods", "lxc", "containerd", "podman", "libpod"} {
			if strings.Contains(cg, needle) {
				vmEvidence = append(vmEvidence, "cgroup "+needle)
				break
			}
		}
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if v := macVendorLinux(ifc.HardwareAddr.String()); v != "" {
				vmEvidence = append(vmEvidence, fmt.Sprintf("MAC %s (%s)", ifc.HardwareAddr, v))
				break
			}
		}
	}
	out = append(out, Check{Category: "vm", Name: "linux.vm_artifacts", Detected: len(vmEvidence) > 0, Detail: strings.Join(vmEvidence, "; ")})

	// ---- Sandbox / analysis host artifacts ----
	var sbEvidence []string
	if h, err := os.Hostname(); err == nil {
		lh := strings.ToLower(h)
		for _, needle := range []string{"sandbox", "cuckoo", "malware", "analysis", "sandboxie"} {
			if strings.Contains(lh, needle) {
				sbEvidence = append(sbEvidence, "hostname="+h)
				break
			}
		}
	}
	if entries, err := os.ReadDir("/proc"); err == nil {
		tools := map[string]bool{"strace": true, "gdb": true, "frida-server": true, "frida": true, "tcpdump": true, "wireshark": true, "dumpcap": true, "cuckoo": true, "qemu-ga": true, "vboxservice": true, "vmtoolsd": true, "xenservice": true}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if _, err := strconv.Atoi(e.Name()); err != nil {
				continue
			}
			comm := strings.ToLower(readFileString(filepath.Join("/proc", e.Name(), "comm")))
			if tools[comm] {
				sbEvidence = append(sbEvidence, "process "+comm)
				if len(sbEvidence) > 4 {
					break
				}
			}
		}
	}
	for _, kv := range os.Environ() {
		name := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		if strings.HasPrefix(name, "SANDBOX") || strings.HasPrefix(name, "CUCKOO") || strings.HasPrefix(name, "FRIDA") {
			sbEvidence = append(sbEvidence, "env "+name)
		}
	}
	out = append(out, Check{Category: "sandbox", Name: "linux.sandbox_artifacts", Detected: len(sbEvidence) > 0, Detail: strings.Join(sbEvidence, "; ")})
	return out
}
