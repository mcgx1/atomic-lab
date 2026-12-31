package botnet

import (
	"strings"
	"sync"
)

// Family profile kinds.
const (
	KindFamily   = "family"
	KindCategory = "category"
	KindToolkit  = "toolkit"
)

// ClassificationStatic marks every family profile as a curated, static
// research classification. It is never a runtime verification result.
const ClassificationStatic = "static-research-classification"

// FamilyProfile is curated metadata about a botnet family, a tool family, or
// a catalog category. It is deliberately separate from Entry: the catalog
// records what was downloaded, while profiles record how the research pass
// classifies it. Profiles are edited by hand and must stay factual; every
// profile carries ClassificationStatic and RuntimeVerified=false.
type FamilyProfile struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Kind              string   `json:"kind"`
	Group             string   `json:"group"`
	Aliases           []string `json:"aliases,omitempty"`
	Summary           string   `json:"summary"`
	C2Model           string   `json:"c2_model,omitempty"`
	Capabilities      []string `json:"capabilities,omitempty"`
	CatalogCategories []string `json:"catalog_categories,omitempty"`
	Repos             []string `json:"repos,omitempty"`
	RelatedRepos      []string `json:"related_repos,omitempty"`
	Coverage          string   `json:"coverage"`
	Classification    string   `json:"classification"`
	RuntimeVerified   bool     `json:"runtime_verified"`
	SourceDocs        []string `json:"source_docs,omitempty"`
}

const (
	docIoT    = "docs/research/GITHUB-IOT-BOTNETS.md"
	docC2     = "docs/research/GITHUB-C2-FRAMEWORKS.md"
	docLoader = "docs/research/GITHUB-LOADER-EVASION.md"
	docDDoS   = "docs/research/GITHUB-DDOS-TOOLS.md"
	docRecent = "docs/research/RECENT-CAMPAIGNS-2025-2026.md"
	docEco    = "docs/research/GITHUB-ECOSYSTEM-MAP.md"
	docAttack = "docs/BOTNET-ATTACK-TECHNIQUES.md"
	docToxNet = "docs/TOXNET-V2-RESEARCH.md"
)

// catalog category repository lists. They mirror catalog.csv and are kept
// here so category profiles can enumerate coverage without runtime scanning of
// botnet-sources/.
var (
	iotBotnetRepos = []string{
		"1Birdo/Mirai-Variant",
		"AtomTM/Atomic-Mirai",
		"Cyb3rHash/Mirai-Source-Code",
		"Hariru0x00/IoT-Botnet-Analysis",
		"Linkatplug/Mirai-Source-Code",
		"Skotizo/Mirai-Spray",
		"USBBios/Joker-Mirai-Botnet-Source-V1",
		"deepfield/public-research",
		"eksses/mirai",
		"gelusus/wxvl",
		"hhy5277/Mirai-Source-Code",
		"ifding/iot-malware",
		"illusionsec/DDOS-archive",
		"jgamblin/Mirai-Source-Code",
		"kn0wl3dge/mozitools",
		"lion001am/Condi-Mirai",
		"mahdixser/SX-C2",
		"murugiclin/darknet",
		"security-prince/Mirai-Source-Code",
		"threatland/TL-BOTS",
		"xuguowong/Mirai-MAL",
	}
	c2FrameworkRepos = []string{
		"0x4meliorate/toxnet",
		"0xNakah/DNSlipstream",
		"ALLann123/BotNet",
		"Haitham8888/ashlNc-backdoor",
		"Isske/Novix",
		"Meresye/ToxNetV2",
		"MoMhaidat05/EdgeStealth-C2",
		"SAAITAAMAA/EtherHiding",
		"Sewer2K/ToxNetV2",
		"Syn2Much/VisionC2",
		"aaron-hobdy/kaiten",
		"adampshaw/Command-and-Control-C2-Infrastructure-Simulation",
		"dntaskmehow/MARABUSE",
		"doop23/toxnet",
		"envyiu/botnet",
		"hoangtuvungcao/hydra_botnet_p2p",
		"jpdias/botnet-lab",
		"malwaredllc/byob",
		"nyzxor/AXIS-Mirai",
		"portbuster1337/ArachneC2",
		"rr-research/polinrider-analysis",
		"skoveit/skovenet",
		"testitok/AXIS-C2",
		"testitok/ToxNetV2",
		"testitok/toxnet",
		"vmeono/botnet-IRC",
		"zarkones/XENA",
		"zer0crypt02/Net-C2",
	}
	loaderRepos = []string{
		"9nickss/shellcode-runner",
		"Aegrah/PANIX",
		"K0D3IN/R0DEV",
		"NeKroFR/rPack",
		"Trevohack/DynastyPersist",
		"adamhlt/TL-WR841N",
		"callrbx/elf-inject",
		"chokepoint/azazel",
		"gianlucaborello/libprocesshider",
		"gotr00t0day/Linux-Malware-Evasion-Techniques",
		"guitmz/ezuri",
		"guitmz/memrun",
		"hackerschoice/bincrypter",
		"kinokopio/memfd_elf",
		"litemars/hARMless",
		"m0nad/Diamorphine",
		"sha-420/SandMan",
		"shard77/blackpill",
		"tanc7/LinuxShellcodeOrELFRunner",
		"upx/upx",
		"voidr3aper-anon/ghost",
	}
	ddosRepos = []string{
		"2476818641/Blackout",
		"Audrise/bedflood",
		"Doseuser/DDOSER",
		"MatrixTM/MHDDoS",
		"MatrixTM26/VSAT",
		"Modegrati/DDOS",
		"NewEraCracker/LOIC",
		"S4tyendra/stress-test",
		"antirez/hping",
		"bad-antics/memcached",
		"cavoq/r_dns-amplifier",
		"epsylon/ufonet",
		"franckferman/Floodles",
		"gatiella/orchardnet-api",
		"giriaryan694-a11y/udp_thunder",
		"gkbrk/slowloris",
		"itsankoff/slowloris",
		"jseidl/GoldenEye",
		"mhdthariq/go-ddos-tools",
		"minatsukix86/vse",
		"pingasbluds/rakfail",
		"rootVIII/gosynflood",
		"semzmaker-star/flood-tool",
		"vicosurge/NTP-Monlist-Amplification-Attack",
	}
	vulnPoCRepos = []string{
		"MuhammadWaseem29/CVE-2025-24016",
		"Ostorlab/agent_asteroid",
		"assetnote/react2shell-scanner",
		"c111mb3r/CVE-2025-20281-2-Cisco-ISE-RCE",
		"gunzf0x/CVE-2025-24893",
		"jokeir07x/CVE-2024-7120-Exploit-by-Dark-07x",
		"lachlan2k/React2Shell-CVE-2025-55182-original-poc",
		"msanft/CVE-2025-55182",
		"netsecfish/tbk_dvr_command_injection",
		"nu113d/CVE-2024-12856",
		"projectdiscovery/nuclei-templates",
		"synthient/public-research",
	}
	ecosystemRepos = []string{
		"AhmedSakrr/toxnet",
		"AjdinHalac/Gommando",
		"BishopFox/sliver",
		"CirqueiraDev/KryptonC2",
		"Droid-MAX/toxnet",
		"Egida/Atomic-Mirai",
		"HavocFramework/Havoc",
		"InjectionSoftwareandSecurityLLC/lupo",
		"L1nixxq69/ToxNetV2",
		"Ne0nd0g/merlin",
		"SaturnsVoid/GoBot2",
		"TokTok/c-toxcore",
		"TokTok/go-toxcore-c",
		"asarlashmit/ToxNetV2",
		"mcgx1/atomic-lab",
		"nyzxor/Reaper-C2",
	}
)

var familyProfiles = []FamilyProfile{
	// ---------------------------------------------------------------- IoT ---
	{
		ID:      "mirai",
		Name:    "Mirai",
		Kind:    KindFamily,
		Group:   "iot-botnet",
		Aliases: []string{"Mirai botnet", "Mirai source"},
		Summary: "Leaked 2016 IoT botnet source plus public mirrors and variants: Telnet weak-credential " +
			"scanning, multi-architecture ELF bots, loader/DLR delivery, and a central CNC issuing " +
			"DDoS commands. Public copies are of mixed completeness and several are forks or wrappers.",
		C2Model: "central CNC over plaintext custom TCP in the original leak; some variants add a web UI or relay",
		Capabilities: []string{
			"Telnet weak-credential brute force (varies by entry)",
			"IPv4 scanning and loader/DLR binary delivery",
			"multi-architecture C bot with attack modules",
			"UDP/TCP/HTTP DDoS command set",
			"process killing, watchdog and persistence vary by variant",
		},
		Repos: []string{
			"jgamblin/Mirai-Source-Code",
			"hhy5277/Mirai-Source-Code",
			"security-prince/Mirai-Source-Code",
			"Cyb3rHash/Mirai-Source-Code",
			"Linkatplug/Mirai-Source-Code",
			"eksses/mirai",
			"1Birdo/Mirai-Variant",
			"USBBios/Joker-Mirai-Botnet-Source-V1",
			"Skotizo/Mirai-Spray",
			"threatland/TL-BOTS",
		},
		RelatedRepos: []string{
			"Hariru0x00/IoT-Botnet-Analysis",
			"deepfield/public-research",
			"xuguowong/Mirai-MAL",
		},
		Coverage: "Direct source mirrors/variants and bundles are present. jgamblin is the 2016 leak snapshot; " +
			"hhy5277 and security-prince are forks with unverified extra bulk; 1Birdo is explicitly incomplete; " +
			"TL-BOTS bundles many variants. Association is by repository name and the static research notes, " +
			"not by re-auditing every file. Hariru0x00, deepfield and xuguowong are analysis/IOC material, not source.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docIoT, docAttack},
	},
	{
		ID:      "gafgyt-bashlite",
		Name:    "Gafgyt / Bashlite",
		Kind:    KindFamily,
		Group:   "iot-botnet",
		Aliases: []string{"Gafgyt", "Bashlite", "Gafgyt/Bashlite", "Lizkebab", "Torlus"},
		Summary: "Gafgyt/Bashlite (also Lizkebab/Torlus) is an IoT botnet family spread through Telnet/SSH " +
			"weak credentials and known device flaws. In this collection its source survives mainly inside " +
			"multi-family leak collections rather than as a standalone complete repository.",
		C2Model: "IRC-like plaintext text protocol; implementations are usually custom client-server rather than public IRC",
		Capabilities: []string{
			"Telnet/SSH weak-credential infection",
			"IRC-style text command handling",
			"UDP/TCP/ICMP/HTTP DDoS command classes",
			"variant-specific persistence and competitor process killing",
		},
		Repos: []string{
			"ifding/iot-malware",
			"threatland/TL-BOTS",
		},
		Coverage: "Bundled sources only: ifding/iot-malware contains BASHLITE/ and lizkebab/ directories per the " +
			"research report, and threatland/TL-BOTS is described as a Mirai + QBot/Gafgyt collection. The " +
			"research pass found no complete standalone new Gafgyt source repository for 2024-2026.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docIoT, docAttack},
	},
	{
		ID:      "qbot",
		Name:    "QBot (IoT; Lizkebab/Torlus lineage)",
		Kind:    KindFamily,
		Group:   "iot-botnet",
		Aliases: []string{"QBot", "QBot IoT", "QBOT"},
		Summary: "QBot here means the 2014-era IoT botnet family in the Lizkebab/Torlus lineage, not the Qakbot " +
			"banking trojan. It appears only indirectly in this catalog, as part of large collections and archives.",
		C2Model:      "central / IRC-like text command model inherited from the Bashlite lineage (research reports)",
		Capabilities: []string{"Telnet weak-credential spread", "DDoS command set", "large variant/edit archives"},
		Repos:        []string{"threatland/TL-BOTS", "ifding/iot-malware", "illusionsec/DDOS-archive"},
		Coverage: "Indirect only: TL-BOTS (TL.QBOT), ifding/iot-malware (lizkebab lineage) and illusionsec/DDOS-archive " +
			"(described by the research pass as Mirai/QBot public and private edits). DDOS-archive is too_large and was " +
			"not downloaded, so its contents are not inspectable in this collection.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docIoT},
	},
	{
		ID:      "mozi",
		Name:    "Mozi",
		Kind:    KindFamily,
		Group:   "iot-botnet",
		Aliases: []string{"Mozi botnet", "mozitools"},
		Summary: "Mozi is a P2P/DHT IoT botnet: nodes discover each other and exchange signed configuration over " +
			"an extended Mainline DHT, maintain persistence with startup scripts, and spread via weak credentials " +
			"and IoT flaws. The collection holds analysis/unpacking tooling, not a complete Mozi bot source.",
		C2Model: "no central C2; P2P/DHT configuration distribution with ECDSA384-signed configs (per cited public analyses)",
		Capabilities: []string{
			"Mainline DHT node discovery and configuration sync",
			"UPX packing with tampered p_info to resist straight unpacking",
			"offline unpack/decode tooling (mozitools)",
			"Telnet weak-credential and IoT CVE spread (public analyses)",
		},
		Repos: []string{"kn0wl3dge/mozitools"},
		Coverage: "Analysis tooling only (unpack/decode/track). No complete Mozi source was found. The tool's track " +
			"subcommand contacts real DHT nodes and must not be run as part of catalog verification or in the lab.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docIoT, docAttack},
	},
	{
		ID:      "hajime",
		Name:    "Hajime",
		Kind:    KindFamily,
		Group:   "iot-botnet",
		Aliases: []string{"Hajime botnet"},
		Summary: "Hajime is a 2016-era P2P/DHT IoT botnet known from public measurement research. The research pass " +
			"found only analyses, IOCs or documentation for it on GitHub, with no verifiable public source code.",
		C2Model:         "P2P/DHT, no central C2 (public research)",
		Capabilities:    []string{"P2P/DHT node discovery", "Telnet weak-credential spread (public analyses)", "no verifiable source code in this collection"},
		Coverage:        "Reference-only: no repository in this catalog is a Hajime source. Analysis repositories must not be treated as source.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docIoT, docAttack},
	},
	{
		ID:      "atomic-mirai",
		Name:    "Atomic-Mirai / Condi-Mirai derivatives",
		Kind:    KindFamily,
		Group:   "iot-botnet",
		Aliases: []string{"Atomic-Mirai", "Condi-Mirai", "Atomic-Mirai/Condi-Mirai", "Reaper-C2", "SX-C2"},
		Summary: "Atomic-Mirai and Condi-Mirai derivatives, including SX-C2 and repositories that describe " +
			"themselves as Atomic-Mirai forks. Typical layout: C bot with attack/killer/anti-debug modules, Go CNC " +
			"with SQLite, and loader/DLR plus dropper. README claims such as layer7/OVH/NFO bypass are not verified.",
		C2Model: "central Go CNC with admin/API/worker layers and SQLite (Atomic-Mirai); variants differ",
		Capabilities: []string{
			"C bot with TCP/UDP attack, killer and anti-debug modules",
			"Go CNC + SQLite + admin/API/workers",
			"loader/DLR and dropper.sh",
			"some variants add scanners or relay/P2P features (README claims)",
		},
		Repos: []string{
			"AtomTM/Atomic-Mirai",
			"lion001am/Condi-Mirai",
			"Egida/Atomic-Mirai",
			"mahdixser/SX-C2",
			"nyzxor/Reaper-C2",
		},
		Coverage: "Direct source present for AtomTM/Atomic-Mirai, lion001am/Condi-Mirai, Egida/Atomic-Mirai and " +
			"mahdixser/SX-C2. nyzxor/Reaper-C2 only self-describes in a search-indexed README as an Atomic-Mirai " +
			"fork/derivative and was not fully read in the research pass. No builds or runtime checks.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docIoT, docEco},
	},

	// ----------------------------------------------------------------- C2 ---
	{
		ID:      "toxnet",
		Name:    "ToxNet / ToxNetV2",
		Kind:    KindFamily,
		Group:   "c2",
		Aliases: []string{"ToxNet", "ToxNetV2", "ToxNet/ToxNetV2", "ToxNet V2", "toxnet"},
		Summary: "ToxNet/ToxNetV2 carries commands between an operator's Tox client and a C2 relay that fronts " +
			"the C payload, using Tox DHT and friend messages for addressing. ToxNetV2's C2 is a central relay for " +
			"all bots: DHT only provides Tox addressing, not a decentralized command plane. Forks are mostly snapshots.",
		C2Model: "Tox DHT + friend messages to a central C2 relay; an optional Tor script has known coverage limits (research audit)",
		Capabilities: []string{
			"Tox ID discovery and friend-message command transport",
			"Go C2 relay plus C payload generator",
			"precompiled multi-architecture bots in some forks",
			"operator uses a standard Tox client; upstream matches an admin public-key prefix",
		},
		Repos: []string{
			"Sewer2K/ToxNetV2",
			"Meresye/ToxNetV2",
			"testitok/ToxNetV2",
			"testitok/toxnet",
			"doop23/toxnet",
			"AhmedSakrr/toxnet",
			"Droid-MAX/toxnet",
			"L1nixxq69/ToxNetV2",
			"asarlashmit/ToxNetV2",
			"0x4meliorate/toxnet",
		},
		RelatedRepos: []string{"TokTok/c-toxcore", "TokTok/go-toxcore-c"},
		Coverage: "Sewer2K/ToxNetV2 is the verifiable upstream recorded for Atomic-Lab's existing third_party " +
			"snapshot per the research docs; several forks are present. 0x4meliorate/toxnet is not_found in this " +
			"collection (GitHub 404 at download time; early same-name project, direct lineage not established). " +
			"TokTok repositories are Tox core libraries, not C2.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docC2, docEco, docToxNet},
	},
	{
		ID:      "byob",
		Name:    "BYOB (Build Your Own Botnet)",
		Kind:    KindFamily,
		Group:   "c2",
		Aliases: []string{"BYOB", "byob", "Build Your Own Botnet"},
		Summary: "BYOB is a Python botnet/post-exploitation framework with a central reverse-TCP C2, " +
			"Web GUI and console operators, SQLite-persisted sessions, and remote module import.",
		C2Model: "central reverse TCP C2 with Web GUI/Console; per-client reverse shell (research snapshot)",
		Capabilities: []string{
			"Python bot/client with modular remote import",
			"SQLite-backed session persistence",
			"Web GUI and console operators",
			"multi-platform payload generator (README claims)",
		},
		Repos:           []string{"malwaredllc/byob"},
		Coverage:        "Direct source present. The research snapshot notes that the README still lists 'Remote Import Encryption' as a TODO; treat security claims as unverified.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docC2},
	},
	{
		ID:      "arachnec2",
		Name:    "ArachneC2",
		Kind:    KindFamily,
		Group:   "c2",
		Aliases: []string{"Arachne"},
		Summary: "ArachneC2 is a Go libp2p C2: DHT discovery with GossipSub fallback, direct multiplexed streams, " +
			"protobuf envelopes and Ed25519 signatures. Operator and implant are peers, with the operator private " +
			"key as the trust root.",
		C2Model: "libp2p P2P (DHT discovery, GossipSub fallback, direct multiplexed streams)",
		Capabilities: []string{
			"protobuf Envelope with Ed25519 signature",
			"operator/implant peer model rooted in the operator key",
			"interactive shell, port forwarding and SOCKS streams",
			"cover traffic and direct protocol IDs (design docs, per research)",
		},
		Repos:           []string{"portbuster1337/ArachneC2"},
		Coverage:        "Direct source present; the research pass describes it as the most complete open P2P C2 in this catalog, but it has not been built or runtime-verified here.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docC2},
	},
	{
		ID:      "hydra",
		Name:    "Hydra P2P botnet",
		Kind:    KindFamily,
		Group:   "c2",
		Aliases: []string{"Hydra", "hydra_botnet_p2p", "Hydra botnet"},
		Summary: "Hydra is a Go/C/Python P2P botnet project (CNC master, UDP gossip mesh, BitTorrent Mainline DHT / " +
			"BEP15 tracker, rendezvous, UPnP/NAT-PMP). The research audit notes committed example keys and default " +
			"credentials in the repository; it is not a safe code base.",
		C2Model: "central CNC master plus UDP P2P gossip/DHT/tracker discovery (research)",
		Capabilities: []string{
			"C bot + Go CNC/tracker + Python tests",
			"DHT/tracker/gossip node discovery",
			"NAT traversal features (UPnP/NAT-PMP)",
			"research audit found committed keys/default credentials",
		},
		Repos:           []string{"hoangtuvungcao/hydra_botnet_p2p"},
		Coverage:        "Direct source present; static research classification only.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docC2, docAttack},
	},
	{
		ID:      "axis-c2",
		Name:    "AXIS-Mirai / AXIS-C2",
		Kind:    KindFamily,
		Group:   "c2",
		Aliases: []string{"AXIS", "AXIS-Mirai", "AXIS-C2"},
		Summary: "AXIS-Mirai / AXIS-C2 pairs a C bot with a Go C2/seeder/relay. Bots act as file seeders: UDP " +
			"49152 carries commands and UDP 49153 serves binaries in 4 KiB chunks. Research found the P2P command/" +
			"file protocol lacks authentication or signatures and noted contradictory WIP versus production-ready claims.",
		C2Model: "optional central TLS C&C plus UDP P2P command/file distribution",
		Capabilities: []string{
			"P2P binary seeding across architectures",
			"UDP command channel (49152) and file chunks (49153)",
			"Go seeder/relay and optional central C&C",
			"README requires changing default credentials (research)",
		},
		Repos:           []string{"nyzxor/AXIS-Mirai", "testitok/AXIS-C2"},
		Coverage:        "Direct source for both repositories. The research treats AXIS as a self-propagation/file-distribution sample, not safe reusable code.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docC2},
	},
	{
		ID:      "visionc2",
		Name:    "VisionC2",
		Kind:    KindFamily,
		Group:   "c2",
		Aliases: []string{"Vision C2", "VisionC2"},
		Summary: "VisionC2 is a Go C2 with a central TLS listener, Tor hidden-service admin access, a SOCKS relay " +
			"and TUI/Telnet/Web interfaces. It implements RBAC, capability-filtered broadcasts and task queues; " +
			"README and architecture docs contradict each other on the authentication algorithm.",
		C2Model: "central TLS 443 plus Tor hidden service for management; SOCKS relay",
		Capabilities: []string{
			"owner/admin/operator/viewer RBAC",
			"bot REGISTER capability report and filtered broadcast",
			"task queue",
			"TUI/Web/Telnet interfaces and SOCKS backconnect",
		},
		Repos:           []string{"Syn2Much/VisionC2"},
		Coverage:        "Direct source present; the authentication documentation conflict is from the research pass and remains unresolved.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docC2},
	},
	{
		ID:      "general-c2",
		Name:    "General-purpose / red-team C2 (reference)",
		Kind:    KindToolkit,
		Group:   "c2",
		Aliases: []string{"Sliver", "Havoc", "Merlin", "XENA"},
		Summary: "General-purpose or red-team C2 frameworks included for architecture comparison rather than as " +
			"botnet families: Sliver, Havoc, Merlin and XENA. Their licensing and intended use differ from the " +
			"leaked botnet material; this catalog neither verifies nor endorses them.",
		C2Model: "mixed: mTLS/HTTP(S)/DNS/SMB or custom transports depending on the framework (README claims; not verified here)",
		Capabilities: []string{
			"modular implants and listeners",
			"operator consoles (CLI, TUI, Web or desktop)",
			"post-exploitation extensibility",
		},
		Repos:           []string{"BishopFox/sliver", "HavocFramework/Havoc", "Ne0nd0g/merlin", "zarkones/XENA"},
		Coverage:        "Direct source present for all four. Static classification only; no builds or runtime tests.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docC2, docEco},
	},

	// ---------------------------------------------------- loaders/evasion ---
	{
		ID:      "panix",
		Name:    "PANIX",
		Kind:    KindToolkit,
		Group:   "loader-evasion",
		Aliases: []string{"PANIX Linux persistence"},
		Summary: "PANIX is a Linux persistence framework whose README lists 87 techniques with paired setup_*/" +
			"revert_* modules. The research pass classes it as detection-engineering oriented, but it remains " +
			"untrusted third-party shell and is never executed by this package.",
		C2Model: "none (local persistence toolkit)",
		Capabilities: []string{
			"persistence technique catalog with paired revert scripts",
			"root/user permission annotations per module",
			"tested across Debian/Ubuntu/RHEL/CentOS per README",
		},
		Repos:           []string{"Aegrah/PANIX"},
		Coverage:        "Direct source present; the 87-technique count and test matrix are README claims recorded by the research pass, not re-verified by execution.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docLoader},
	},
	{
		ID:      "harmless",
		Name:    "hARMless",
		Kind:    KindToolkit,
		Group:   "loader-evasion",
		Aliases: []string{"hARMless ELF packer", "hARMless loader"},
		Summary: "hARMless is an ELF packer/loader (ARM64, x86-64) with in-place and memfd execution backends, " +
			"anti-analysis features and self-delete. Its author notes keys are embedded in the artifact and GCM " +
			"provides integrity rather than secrecy; the research pass still classes it as an attack primitive.",
		C2Model: "none (local packer/loader)",
		Capabilities: []string{
			"in-place PT_LOAD mapping and memfd execution backends",
			"anti-analysis/anti-debug features (README)",
			"self-delete and process-name spoofing options",
			"ELF packing for Linux ARM64/x86-64",
		},
		Repos:           []string{"litemars/hARMless"},
		Coverage:        "Direct source present; not built or executed. Also listed under memfd-elf-loaders for its memfd backend.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docLoader},
	},
	{
		ID:      "rpack",
		Name:    "rPack",
		Kind:    KindToolkit,
		Group:   "loader-evasion",
		Aliases: []string{"rPack ELF packer"},
		Summary: "rPack is a Rust ELF packer for Linux x86-64 with an --anti-vm option, advertised as resisting " +
			"static and dynamic analysis. The research pass records no license file in the repository.",
		C2Model:         "none (local packer)",
		Capabilities:    []string{"ELF packing for Linux x86-64", "optional anti-VM", "static/dynamic analysis resistance claims (README)"},
		Repos:           []string{"NeKroFR/rPack"},
		Coverage:        "Direct source present; no build or runtime verification.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docLoader},
	},
	{
		ID:      "memfd-elf-loaders",
		Name:    "memfd / ELF in-memory loaders",
		Kind:    KindToolkit,
		Group:   "loader-evasion",
		Aliases: []string{"memfd", "ELF loaders", "memrun", "memfd_elf", "shellcode runner"},
		Summary: "Memory-execution primitives: memfd_create + write + execve('/proc/self/fd/N'), in-process ELF " +
			"loading, and mmap RWX shellcode runners. Some add download, self-delete and process spoofing. These are " +
			"loaders and primitives, not complete botnets.",
		C2Model: "none (local loader primitives)",
		Capabilities: []string{
			"memfd_create + execve fileless ELF execution",
			"in-process ELF/shellcode mapping",
			"argv[0] / process-name spoofing in some entries",
			"download-and-execute and self-delete in some entries",
		},
		Repos: []string{
			"guitmz/memrun",
			"kinokopio/memfd_elf",
			"tanc7/LinuxShellcodeOrELFRunner",
			"9nickss/shellcode-runner",
			"guitmz/ezuri",
			"litemars/hARMless",
		},
		Coverage: "Direct source present. memrun is the minimal reference; memfd_elf and LinuxShellcodeOrELFRunner add " +
			"download/self-delete features; hARMless also has its own profile. No runtime verification.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docLoader},
	},

	// ---------------------------------------------------------- DDoS tools ---
	{
		ID:      "mhddos",
		Name:    "MHDDoS",
		Kind:    KindToolkit,
		Group:   "ddos",
		Aliases: []string{"MHDDoS", "MatrixTM/MHDDoS"},
		Summary: "MHDDoS is a Python 3.11+ multi-vector DDoS toolkit (MIT). The research pass records about 25 L7 " +
			"HTTP(S) methods plus L4 methods and amplification helpers, making it the broadest Python toolkit here.",
		C2Model: "none (operator CLI)",
		Capabilities: []string{
			"L7 HTTP(S) flood methods (GET, POST, HEAD, SLOW, ...)",
			"L4 TCP/UDP/SYN and protocol-specific methods",
			"proxy and User-Agent rotation helpers (README)",
		},
		Repos:           []string{"MatrixTM/MHDDoS"},
		Coverage:        "Direct source present; method list comes from the README/research pass and was not executed.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docDDoS},
	},
	{
		ID:      "ufonet",
		Name:    "UFONet",
		Kind:    KindToolkit,
		Group:   "ddos",
		Aliases: []string{"UFONet", "ufonet"},
		Summary: "UFONet is a Python/Scapy toolkit (GPLv3) that abuses third-party open redirects as 'zombies' " +
			"for L7 HTTP requests and provides L3/L4 protocol abuses (UFOSYN, UFOACK, UFORST, XMAS, RUDY and others).",
		C2Model: "none (operator CLI; 'zombies' are open-redirect endpoints, not compromised hosts)",
		Capabilities: []string{
			"open-redirect abuse for L7 request origination",
			"Scapy-based L3/L4 protocol floods",
			"RUDY and HTTP/2 RAPIDRESET-style methods per README",
		},
		Repos:           []string{"epsylon/ufonet"},
		Coverage:        "Direct source present; capability names are README/research claims.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docDDoS},
	},
	{
		ID:      "goldeneye",
		Name:    "GoldenEye",
		Kind:    KindToolkit,
		Group:   "ddos",
		Aliases: []string{"GoldenEye", "GoldenEye DoS"},
		Summary: "GoldenEye is a classic Python L7 HTTP DoS script using HTTP Keep-Alive and no-cache headers with " +
			"randomized User-Agent/Referer and many parallel sockets; last push 2023 per the research snapshot.",
		C2Model:         "none (operator CLI)",
		Capabilities:    []string{"HTTP Keep-Alive + no-cache exhaustion", "randomized User-Agent/Referer", "many parallel sockets"},
		Repos:           []string{"jseidl/GoldenEye"},
		Coverage:        "Direct source present; legacy tool, effectiveness against modern CDN/WAF is limited (research).",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docDDoS},
	},
	{
		ID:      "slowloris",
		Name:    "Slowloris",
		Kind:    KindToolkit,
		Group:   "ddos",
		Aliases: []string{"Slowloris", "slow loris"},
		Summary: "Slowloris implementations in the catalog: gkbrk/slowloris (Python, MIT) keeps many half-open HTTP " +
			"connections and sends headers slowly; itsankoff/slowloris is a Go implementation with a local test " +
			"server and stats.",
		C2Model: "none (operator CLI)",
		Capabilities: []string{
			"half-open HTTP connections with slowly dribbled headers",
			"single-source low-bandwidth L7 exhaustion",
			"Go variant includes a local test server",
		},
		Repos:           []string{"gkbrk/slowloris", "itsankoff/slowloris"},
		Coverage:        "Direct source present; gkbrk is the short semantic reference, itsankoff is Go and low-star per research.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docDDoS},
	},

	// ------------------------------------------------- category profiles ---
	{
		ID:                "iot-botnets",
		Name:              "IoT botnet source collections",
		Kind:              KindCategory,
		Group:             "iot-botnet",
		Aliases:           []string{"IoT botnets", "iot"},
		CatalogCategories: []string{"iot-botnets"},
		Summary: "Mirai mirrors/variants, Atomic/Condi-Mirai derivatives, Gafgyt/QBot collections, Mozi analysis " +
			"tooling and IoT research/IOC collections. Many entries are forks or mirrors; presence in the collection " +
			"is not evidence of originality or operational quality.",
		C2Model: "mostly central TCP/CNC; Atomic-Mirai adds Go CNC + SQLite; Mozi tooling relates to DHT",
		Capabilities: []string{
			"Telnet brute force and raw scanning",
			"multi-architecture ELF bot, loader and DLR",
			"DDoS command sets",
			"analysis/IOC-only entries are mixed in",
		},
		Repos:           iotBotnetRepos,
		Coverage:        "Direct source, mirrors, partial variants, analysis tooling and research data; see each entry's status and notes.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docIoT, docAttack},
	},
	{
		ID:                "c2-frameworks",
		Name:              "C2 frameworks and C2 research",
		Kind:              KindCategory,
		Group:             "c2",
		Aliases:           []string{"C2 frameworks", "c2"},
		CatalogCategories: []string{"c2-frameworks"},
		Summary: "Central and P2P C2 projects: ToxNet/ToxNetV2 relay, BYOB, ArachneC2, Hydra, AXIS, VisionC2, plus " +
			"smaller P2P/blockchain/HTTP experiments and analysis repositories. Topology labels are often inflated; " +
			"see each family profile for the research pass's classification.",
		C2Model: "mixed: central reverse TCP/TLS, Tox relay, libp2p P2P, DHT/gossip, blockchain dead-drop",
		Capabilities: []string{
			"operator consoles and session persistence",
			"central or P2P command transport",
			"payload/bot builders and module systems",
			"some entries are analysis-only (e.g. polinrider-analysis)",
		},
		Repos:           c2FrameworkRepos,
		Coverage:        "Direct source for most entries; 0x4meliorate/toxnet is not_found; some entries are research only. No build/runtime verification.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docC2, docEco},
	},
	{
		ID:                "loaders-evasion",
		Name:              "Loaders, packers and evasion primitives",
		Kind:              KindCategory,
		Group:             "loader-evasion",
		Aliases:           []string{"loaders", "evasion", "loaders-evasion"},
		CatalogCategories: []string{"loaders-evasion"},
		Summary: "ELF loaders/packers, memory execution, persistence frameworks, rootkit/hider primitives, and the " +
			"legitimate UPX packer as a baseline. Repositories range from defensive detection-engineering tooling " +
			"to attack primitives; all remain untrusted third-party code.",
		C2Model: "none (local loaders, packers, persistence and hiders)",
		Capabilities: []string{
			"memfd / in-process ELF execution",
			"crypting, packing and anti-analysis",
			"Linux persistence technique catalogs",
			"process hiding and LKM rootkits",
		},
		Repos:           loaderRepos,
		Coverage:        "Direct source present for all entries. Several have no license; research-pass classification, no static-rule or runtime validation here.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docLoader},
	},
	{
		ID:                "ddos-tools",
		Name:              "DDoS tools and amplification PoCs",
		Kind:              KindCategory,
		Group:             "ddos",
		Aliases:           []string{"DDoS tools", "ddos"},
		CatalogCategories: []string{"ddos-tools"},
		Summary: "Operator-driven L7/L4 flood tools, Slowloris variants, legacy LOIC/hping/GoldenEye and reflection/" +
			"amplification PoCs. These are standalone tools rather than botnets; many are low-star rewrites and " +
			"README capability claims are not validated here.",
		C2Model: "none (operator CLI/GUI; UFONet's 'zombies' are open redirects)",
		Capabilities: []string{
			"L7 HTTP(S) request and slow-connection exhaustion",
			"L4 TCP/UDP/SYN and protocol-specific floods",
			"DNS/NTP/Memcached reflection-amplification PoCs",
			"legacy baselines (LOIC, hping, GoldenEye, slowloris)",
		},
		Repos:           ddosRepos,
		Coverage:        "Direct source present for all entries; no execution or effectiveness measurement was performed.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docDDoS},
	},
	{
		ID:                "vuln-pocs",
		Name:              "Recent campaign PoCs and research (2024-2026)",
		Kind:              KindCategory,
		Group:             "campaign-poc",
		Aliases:           []string{"recent-campaign-poc", "recent-campaigns", "campaign-pocs", "vuln-pocs", "CVE PoCs"},
		CatalogCategories: []string{"vuln-pocs"},
		Summary: "Entry-point PoCs, scanners, templates and research data tied to 2024-2026 botnet campaigns: " +
			"CVE-2025-55182 React2Shell (React Server Components pre-auth RCE), CVE-2025-24016 (Wazuh), " +
			"CVE-2025-20281 (Cisco ISE), CVE-2025-24893 (XWiki), CVE-2024-12856 (Four-Faith), CVE-2024-7120 " +
			"(Raisecom) and CVE-2024-3721 (TBK DVR), among others. These are not botnet source.",
		C2Model: "not applicable (campaign entry points / research data)",
		Capabilities: []string{
			"CVE PoCs/exploit scripts for campaign entry points",
			"nuclei templates (projectdiscovery/nuclei-templates)",
			"scanners (assetnote/react2shell-scanner)",
			"research/IOC collections (synthient/public-research, Ostorlab/agent_asteroid)",
		},
		Repos: vulnPoCRepos,
		Coverage: "Direct source present. Inclusion does not mean a PoC is functional or was observed in the wild; " +
			"see RECENT-CAMPAIGNS-2025-2026.md for evidence quality and prerequisites.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docRecent},
	},
	{
		ID:                "ecosystem-extras",
		Name:              "Ecosystem extras, forks and adjacent C2",
		Kind:              KindCategory,
		Group:             "ecosystem",
		Aliases:           []string{"ecosystem", "extras", "ecosystem-extras"},
		CatalogCategories: []string{"ecosystem-extras"},
		Summary: "Adjacent repositories: ToxNet/ToxNetV2 and Atomic-Mirai forks, Tox core libraries (c-toxcore, " +
			"go-toxcore-c), general C2/red-team frameworks (Sliver, Havoc, Merlin, lupo, Gommando, GoBot2, KryptonC2), " +
			"other C2 projects, and the public atomic-lab upstream. Forks mostly duplicate upstream and should be " +
			"hash-compared before use.",
		C2Model: "mixed",
		Capabilities: []string{
			"forks and duplicates of upstream projects",
			"general-purpose/red-team C2 frameworks",
			"Tox protocol core libraries",
			"adjacent C2 experiments",
		},
		Repos:           ecosystemRepos,
		Coverage:        "Direct source present for all entries; forks are not deduplicated. Static classification only.",
		Classification:  ClassificationStatic,
		RuntimeVerified: false,
		SourceDocs:      []string{docEco, docC2},
	},
}

var (
	familyIndexOnce sync.Once
	familyByKey     map[string]int
	familiesByRepo  map[string][]int
)

func ensureFamilyIndex() {
	familyIndexOnce.Do(func() {
		familyByKey = make(map[string]int, len(familyProfiles)*4)
		familiesByRepo = make(map[string][]int, 160)
		for i, profile := range familyProfiles {
			addFamilyKey(familyByKey, profile.ID, i)
			addFamilyKey(familyByKey, profile.Name, i)
			for _, alias := range profile.Aliases {
				addFamilyKey(familyByKey, alias, i)
			}
			// First occurrence wins so that a repo listed in its family profile
			// before its category profile is reported in that order.
			for _, repo := range append(append([]string{}, profile.Repos...), profile.RelatedRepos...) {
				key := strings.ToLower(repo)
				familiesByRepo[key] = append(familiesByRepo[key], i)
			}
		}
	})
}

func addFamilyKey(index map[string]int, key string, profileIndex int) {
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" {
		return
	}
	if _, exists := index[key]; !exists {
		index[key] = profileIndex
	}
}

func cloneProfile(profile FamilyProfile) FamilyProfile {
	out := profile
	out.Aliases = append([]string(nil), profile.Aliases...)
	out.Capabilities = append([]string(nil), profile.Capabilities...)
	out.CatalogCategories = append([]string(nil), profile.CatalogCategories...)
	out.Repos = append([]string(nil), profile.Repos...)
	out.RelatedRepos = append([]string(nil), profile.RelatedRepos...)
	out.SourceDocs = append([]string(nil), profile.SourceDocs...)
	return out
}

// Families returns all curated family/category profiles in display order.
// The returned slice and its nested slices are copies.
func Families() []FamilyProfile {
	out := make([]FamilyProfile, len(familyProfiles))
	for i, profile := range familyProfiles {
		out[i] = cloneProfile(profile)
	}
	return out
}

// Family looks up one profile by ID, name or alias (case-insensitive).
func Family(idOrName string) (FamilyProfile, bool) {
	ensureFamilyIndex()
	index, ok := familyByKey[strings.ToLower(strings.TrimSpace(idOrName))]
	if !ok {
		return FamilyProfile{}, false
	}
	return cloneProfile(familyProfiles[index]), true
}

// FamiliesFor returns every profile that lists repo in Repos or RelatedRepos,
// in profile definition order. Returns an empty slice when none match.
func FamiliesFor(repo string) []FamilyProfile {
	ensureFamilyIndex()
	indices := familiesByRepo[strings.ToLower(strings.TrimSpace(repo))]
	out := make([]FamilyProfile, 0, len(indices))
	for _, i := range indices {
		out = append(out, cloneProfile(familyProfiles[i]))
	}
	return out
}

// FamilyIDsForRepo returns just the profile IDs for repo.
func FamilyIDsForRepo(repo string) []string {
	ensureFamilyIndex()
	indices := familiesByRepo[strings.ToLower(strings.TrimSpace(repo))]
	out := make([]string, 0, len(indices))
	for _, i := range indices {
		out = append(out, familyProfiles[i].ID)
	}
	return out
}

// profileSearchTerms returns the family terms associated with a repository for
// catalog search (IDs, names and aliases only; not summaries or capabilities).
func profileSearchTerms(repo string) []string {
	ensureFamilyIndex()
	indices := familiesByRepo[strings.ToLower(repo)]
	if len(indices) == 0 {
		return nil
	}
	terms := make([]string, 0, len(indices)*4)
	for _, i := range indices {
		profile := familyProfiles[i]
		terms = append(terms, profile.ID, profile.Name)
		terms = append(terms, profile.Aliases...)
	}
	return terms
}
