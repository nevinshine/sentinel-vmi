# Sentinel VMI

### KVM-backed Virtual Machine Introspection & Mediation Architecture

<p align="center">
  <img src="https://img.shields.io/badge/Architecture-AMD--V%20%2F%20ARMv8-orange?style=for-the-badge&logo=amd" />
  <img src="https://img.shields.io/badge/Layer-Hypervisor%20%2F%20EL2-blueviolet?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Research-eBPF%20%2F%20VMI-00b894?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Status-Experimental%20Research-yellow?style=for-the-badge" />
</p>

> **Status:** Experimental research repository. The hypervisor-based VMI architecture is a design target; the current source snapshot contains supporting eBPF attribution experiments and a separate XDP enforcement prototype, not a complete KVM introspection engine.

---

## Threat Model

Sentinel VMI is designed around a security problem in which the guest operating system can no longer be trusted.

A compromised guest kernel can manipulate its own data structures, falsify telemetry, hide processes, and interfere with monitoring software executing inside the guest. A monitoring mechanism that relies exclusively on guest-kernel telemetry therefore cannot establish an independent view of guest state.

The proposed Sentinel VMI architecture explores using an external virtualization boundary to inspect guest memory and, eventually, enforce integrity policies independently of guest-kernel cooperation.

**Target threat model**

- Kernel-mode rootkits and malicious modifications to selected guest kernel structures.
- Manipulation of guest process lists and other kernel metadata.
- Unauthorized modifications to selected guest memory regions.
- Guest-kernel tampering with monitoring and security telemetry.
- Attempts to bypass security controls operating exclusively inside the guest.

**Trust assumptions**

- The host kernel and KVM virtualization layer remain trusted.
- The VMM and its management components are within the trusted computing base.
- The processor's virtualization implementation operates correctly.
- Host-side introspection state and policy data are protected from guest modification.
- Guest memory layouts and symbols are resolved using information appropriate to the guest kernel version.

**Out of scope / limitations**

- Host-kernel compromise and hypervisor escape.
- Malicious firmware or compromised hardware trust roots.
- Microarchitectural side channels such as Spectre and Meltdown.
- Device DMA attacks without appropriate IOMMU and device-isolation protections.
- Guarantees against every possible kernel rootkit or memory-corruption technique.

> [!IMPORTANT]
> A hypervisor-based monitor can establish a separate trust boundary from the guest, but it is not automatically immune to attacks. KVM relies on the host Linux kernel, and a compromised host or vulnerable virtualization layer can invalidate the monitor's assumptions. Sentinel VMI must demonstrate this separation through an independently tested implementation rather than relying on the hypervisor label alone.

---

Sentinel VMI is intended to become the hypervisor-assisted introspection layer of the broader Sentinel security architecture.

The long-term design investigates two virtualization environments:

- **AMD x86-64:** KVM, AMD-V (SVM), Nested Page Tables (NPT), and virtualization exits.
- **ARM64:** EL2 virtualization and Stage-2 address translation.

These are separate architectural implementation paths. The ARM Stage-2 mechanisms described later in this document are not an implementation of AMD NPT, and neither path is currently integrated into a complete Sentinel VMI runtime in this repository snapshot.

The repository also preserves earlier experiments in process-to-network attribution, application observability, and XDP-based network enforcement. These are documented separately from the proposed hypervisor engine.

---

## What is Sentinel VMI? (The Simple Version)

Imagine the operating system kernel (Ring 0) is a vault inside a high-security building.

If a rootkit gains control of the vault, it may be able to manipulate the cameras, disable alarms, or conceal activity from monitoring software located inside that same vault.

Traditional in-guest security mechanisms have a fundamental limitation: they operate within the environment they are attempting to protect.

**Sentinel VMI explores moving the inspection boundary outside the guest operating system.**

The hypervisor acts as an external observation and mediation layer. It can inspect guest memory through virtualization interfaces without relying exclusively on information reported by the guest kernel.

The intended architecture is to:

- Inspect selected guest kernel structures from outside the guest.
- Detect unauthorized changes to sensitive memory regions.
- Attribute suspicious guest execution to relevant processes where reliable evidence exists.
- Generate security events independently of guest-kernel telemetry.
- Eventually coordinate external network or runtime enforcement.

The proposed enforcement model includes hardware-backed protection of selected guest memory pages using NPT or Stage-2 permissions. Such protection requires appropriate hypervisor integration and fault handling; it is not currently implemented in the checked-in source.

> [!IMPORTANT]
> Sentinel VMI's intended trust model treats guest-kernel telemetry as untrusted when the guest is assumed compromised. Host-side introspection and enforcement must remain outside the guest's trust boundary. The current repository does not yet provide the complete implementation needed to establish this guarantee.

---

## How It Works (Technical Deep Dive)

The proposed architecture places introspection and policy enforcement at the virtualization boundary.

On x86-64, AMD-V provides the SVM virtualization environment, with Nested Page Tables providing guest-physical to host-physical address translation and associated access permissions.

On ARM64, EL2 controls the virtualization environment and Stage-2 translation constrains guest access to intermediate physical addresses.

The architectural objective is similar across both platforms: control how guest memory is mapped and accessed from a more privileged virtualization context.

### Architecture

The following diagram describes the **target architecture**, not a verified end-to-end implementation.

```mermaid
graph TD
    classDef userSpace fill:#1e1e1e,stroke:#3776AB,stroke-width:2px,color:#fff
    classDef kernelSpace fill:#1e1e1e,stroke:#D22128,stroke-width:2px,color:#fff
    classDef hyperSpace fill:#1e1e1e,stroke:#00ADD8,stroke-width:2px,color:#fff
    classDef bridgeSpace fill:#1e1e1e,stroke:#E5C07B,stroke-width:2px,color:#fff

    subgraph Ring_3 ["Guest Userspace"]
        A["User Process"] -->|Syscall| K
    end

    subgraph Ring_0 ["Guest Kernel - Potentially Compromised"]
        K["Linux Kernel"] --> SCT[("sys_call_table")]
        K --> TASKS[("Process Structures")]
    end

    subgraph Hypervisor ["Host / Hypervisor Trust Boundary"]
        SCT -.->|Protected-page violation| NPF["Virtualization Fault Handling"]
        NPF --> ANALYSIS["Fault Analysis"]
        ANALYSIS -->|Authorized operation| RESUME["Controlled Resume"]
        ANALYSIS -->|Suspicious modification| DETECT["Integrity Detection"]
        DETECT --> WALKER["Guest Memory Analysis"]
        WALKER --> BRIDGE["Security Event Producer"]
    end

    subgraph Cross_Layer ["Proposed External Enforcement"]
        BRIDGE -->|Process / Flow Context| TELOS["Telos Runtime"]
        BRIDGE -->|Network Flow Decision| XDP["Hyperion XDP"]
        TELOS --> RESPONSE["Runtime Policy Response"]
        XDP --> DROP["XDP_DROP"]
    end

    class A userSpace
    class K,SCT,TASKS kernelSpace
    class NPF,ANALYSIS,RESUME,DETECT,WALKER,BRIDGE hyperSpace
    class TELOS,XDP,RESPONSE,DROP bridgeSpace
```

The diagram shows the intended relationship between guest introspection and external enforcement. The current repository does not contain the complete guest-memory fault-monitoring or cross-layer event path represented here.

### The Four-Phase Architecture

The original Sentinel VMI design is organized into four foundational phases.

Each phase represents an engineering objective. The phase descriptions below distinguish the intended architecture from the implementation currently present.

**Phase 1: Raw Memory Introspection**

*Objective: Establish an external guest-memory inspection interface.*

Design requirements:

- KVM file descriptor management and VM session lifecycle.
- KVMI-v7 API handshake and session establishment where supported.
- Raw guest physical memory reads through a supported introspection interface.
- Guest virtual address to guest physical address translation.
- Guest physical address to host-backed memory resolution through KVM memory metadata.
- VM pause/resume and safe cleanup of introspection resources.
- Error handling for invalid addresses, unavailable mappings, and transient access failures.

An important distinction is that guest physical addresses are not automatically host physical addresses.

For a conventional KVM guest, guest physical memory is associated with userspace-backed memory slots. An introspection implementation must understand the memory-slot mapping when resolving guest physical addresses to their host-side backing.

**Current status:** No root-level KVM/KVMI session manager or guest-memory access implementation is present in the current source tree.

---

**Phase 2: Semantic Gap Bridging**

*Objective: Convert raw guest memory into meaningful kernel-level information.*

A raw memory reader alone cannot determine whether a process is hidden, whether credentials have changed, or whether a kernel structure is inconsistent.

The proposed semantic layer interprets guest memory using kernel symbols, type information, and structure offsets.

Design requirements:

- BTF-first offset discovery.
- Kernel-version identification and profile matching.
- Carefully validated fallback offsets where BTF is unavailable.
- `init_task` resolution and process-list traversal.
- Extraction of PID, TGID, PPID, `comm`, `mm`, files, and namespaces.
- Credential inspection, including UID, GID, EUID, EGID, and capabilities.
- Process ancestry reconstruction.
- Detection research for hidden tasks, suspicious process relationships, and structural inconsistencies.

Potential analysis areas:

| Analysis Area | Intended Observation |
|:---|:---|
| Process visibility | Compare externally reconstructed processes with guest-reported process lists |
| Credential changes | Detect unexpected changes in privilege state |
| Process ancestry | Identify unusual parent-child relationships |
| Memory mappings | Inspect selected `mm_struct` and `vm_area_struct` metadata |
| Kernel structures | Detect inconsistencies in selected linked data structures |
| Execution history | Correlate changes over time rather than relying on isolated snapshots |

**Current status:** The current repository contains experimental application and network attribution code, not the external Linux `task_struct` introspection engine described here.

---

**Phase 3: NPT Guard (The Core Hardware-Enforcement Objective)**

*Objective: Investigate hardware-enforced integrity protection for selected guest memory.*

The proposed AMD x86-64 implementation explores protecting sensitive guest memory pages through Nested Page Tables.

Potential protection targets include:

- `sys_call_table`.
- Selected kernel text regions.
- IDT and GDT structures.
- Kernel entry-related state such as LSTAR, where the architecture and implementation permit meaningful monitoring.

The proposed protection lifecycle is:

1. Resolve the target guest memory region.
2. Translate the guest virtual address into the relevant guest physical address.
3. Determine the associated KVM memory backing.
4. Establish an external protection policy.
5. Detect a protected-page access violation through the virtualization fault path.
6. Classify the operation and decide whether it can safely resume.
7. Re-establish protection after any permitted modification.

**Important implementation constraint**

A standard KVM userspace interface does not expose a general-purpose ioctl for arbitrary per-page NPT policy manipulation or a complete userspace `#NPF` trap engine.

KVM exposes memory-region operations and selected memory attributes, but a custom page-protection and fault-classification design must be implemented at the appropriate KVM/hypervisor layer. The existence of AMD-V or NPT support alone does not provide the proposed engine.

**Current status:** No NPT guard, protected-page lifecycle, or `#NPF` handler is present in the current source tree.

---

**Phase 4: Cross-Layer Bridge**

*Objective: Connect independently generated security evidence to external enforcement systems.*

The broader Sentinel architecture intends to use VMI findings as inputs to other security components.

The proposed data flow is:

- Guest-memory analysis identifies suspicious state.
- A trusted producer creates a structured security event.
- Event attribution associates the finding with a process or network flow where possible.
- External runtime and network enforcement components receive the relevant decision.
- Policy changes are applied with explicit lifecycle and recovery handling.

The original design includes:

- A pinned eBPF map as a possible low-latency event interface.
- Process and threat-level metadata.
- Hyperion XDP network enforcement.
- Telos Runtime policy or taint updates.
- Sentinel Runtime security responses.
- Event deduplication and escalation.

**Current status:** The repository contains a separate Hyperion XDP implementation and experimental attribution code. It does not contain the proposed VMI producer, shared `vmi_alert_map` contract, or verified integration with Telos Runtime.

> [!NOTE]
> Process IDs and packet identities are not interchangeable. XDP operates on packet metadata and does not inherently know the originating host process. A real process-to-network enforcement pipeline must establish and validate the mapping between process identity, socket identity, and network-flow identity before an XDP policy can be applied.

### Cross-Layer Signal Flow

The following represents the intended future path:

```text
External guest-memory inspection
       |
       v
Integrity or structural anomaly
       |
       v
Security event generation
       |
       v
Process / execution attribution
       |
       v
Network-flow correlation
       |
       +----> Hyperion XDP policy
       |
       +----> Telos Runtime policy
       |
       +----> Sentinel Runtime response
```

No claim of automatic packet isolation or zero-byte exfiltration is made for the current repository snapshot.

---

## Stage 2 Memory Translation Mechanics

This section describes the ARM64 virtualization design path. It is an architectural reference for a future ARM implementation, not evidence that the current project already implements Stage-2 page-table management.

In AArch64 virtualization, guest memory accesses are translated through two address-translation stages:

\[
\text{VA} \rightarrow \text{IPA} \rightarrow \text{PA}
\]

Where:

- **VA:** Virtual Address generated by the guest execution context.
- **IPA:** Intermediate Physical Address produced by the guest Stage-1 translation.
- **PA:** Physical Address produced by the hypervisor-controlled Stage-2 translation.

Stage 1 is controlled by the guest translation regime. Stage 2 is controlled by the virtualization environment.

The hypervisor therefore has a mechanism to constrain which host physical memory is accessible through guest intermediate physical addresses.

### Relevant EL2 Registers

The proposed ARM implementation would need to understand the following architectural state:

- **`VTCR_EL2` — Virtualization Translation Control Register:** Controls Stage-2 translation parameters, including translation granule, address size, and starting level. Applicable fields depend on the selected architectural features.
- **`VTTBR_EL2` — Virtualization Translation Table Base Register:** Holds the base address and associated context information for the Stage-2 translation tables.

These registers are part of the Stage-2 translation mechanism. They are not interchangeable with AMD NPT configuration.

### Stage-2 Access Permissions (S2AP)

The `S2AP` field controls Stage-2 data access permissions for the guest's Stage-2 translation regime.

The encodings are:

| S2AP[1:0] | Access Permission | Sentinel VMI Design Objective |
|:---:|:---|:---|
| `0b00` | No access | Deny data access to the region |
| `0b01` | Read-only | Permit observation while preventing guest writes |
| `0b10` | Write-only | Permit writes while denying reads, where appropriate |
| `0b11` | Read/write | Permit both reads and writes, subject to Stage-1 restrictions |

The effective permissions are constrained by the combination of Stage-1 and Stage-2 permissions.

**Execution permissions are controlled separately** by Stage-2 execute-never attributes such as the applicable `S2XN`/`S2PXN` fields and architectural extensions. `S2AP` alone is not an execute-permission control.

A proposed protection policy for a sensitive guest data page would generally investigate read-only Stage-2 access so that guest write attempts cause a Stage-2 permission fault.

This is a design mechanism, not an implemented Sentinel VMI feature.

### The HPFAR_EL2 Permission-Fault Consideration

When an access violates Stage-2 translation constraints, the resulting abort is handled according to the architectural exception-routing rules.

The hypervisor must inspect the exception syndrome and determine whether the relevant fault-address registers are valid for that particular fault.

Relevant registers include:

- **`ESR_EL2`:** Holds the exception syndrome, including the exception class and instruction/data abort fault information.
- **`FAR_EL2`:** Holds the faulting virtual address for applicable synchronous abort exceptions taken to EL2.
- **`HPFAR_EL2`:** Holds the faulting IPA for specific classes of Stage-2 faults.

> [!WARNING]
> **Do not assume that HPFAR_EL2 is valid for every Stage-2 permission fault.** Its validity depends on the fault class and whether the Stage-2 fault occurred during a Stage-1 translation-table walk. For a final data-access Stage-2 permission fault, the register can be architecturally UNKNOWN. The implementation must use the syndrome and the architecture's validity rules instead of unconditionally treating HPFAR_EL2 as the faulting IPA.

### Address-Translation Fallback

One possible diagnostic technique is to use an explicit Stage-1 address-translation operation to recover the IPA from a faulting virtual address, where the execution context and fault conditions permit it.

A conceptual sequence is:

1. Capture `FAR_EL2` for the relevant exception.
2. Decode `ESR_EL2` and establish the exact fault class.
3. Determine whether `HPFAR_EL2` is valid.
4. Where appropriate, execute an `AT S1E1R` translation operation using the relevant guest Stage-1 context.
5. Inspect `PAR_EL1` and check its fault status before using the resulting address.
6. Preserve and restore architectural state as required by the implementation.

**Conceptual fallback path:**

```text
ESR_EL2
   |
   v
Determine fault type and validity
   |
   +----> HPFAR_EL2 valid
   |          |
   |          v
   |        Recover IPA
   |
   +----> HPFAR_EL2 unavailable
              |
              v
       Validate translation context
              |
              v
          AT S1E1R
              |
              v
            PAR_EL1
              |
              v
        Validate translation result
```

This procedure is not a universal fallback. An address-translation instruction can itself encounter translation failures, and the result must not be used unless its fault state and execution regime have been validated.

The use of these architectural operations requires careful integration with the guest's translation regime and the host hypervisor's exception-handling requirements.

---

## Features and Implementation Scope

The original feature set describes the intended direction of Sentinel VMI. The following table separates design objectives from the current source snapshot.

| Feature | Intended Function | Current Status |
|:---|:---|:---|
| Raw Memory Introspection | Read guest physical memory through an external VMI interface | Not present in current source |
| Memory Layout Parsing | Interpret guest kernel structures using BTF/profile data | Not present in current source |
| Process Introspection | Reconstruct guest process state independently | Not present in current source |
| NPT Guard | Protect selected guest pages through AMD NPT permissions | Design objective |
| Stage-2 Guard | Protect selected guest pages through ARM Stage-2 permissions | Design objective |
| `#NPF` Handling | Classify virtualization faults associated with protected memory | Not present in current source |
| Multi-Region Integrity | Monitor selected kernel integrity regions | Design objective |
| Behavioral Analytics | Analyze externally observed guest execution state | Design objective |
| Cross-Layer Bridge | Propagate trusted VMI events to enforcement components | Not integrated |
| Process-to-Flow Attribution | Associate process metadata with network-flow state | Experimental Phase 8A code present |
| Multiplexed Connection Falsification | Investigate connection-level attribution limitations | Experimental Phase 8B code present |
| Go HTTP Observability | Explore request-level metadata extraction through uprobes | Experimental Phase 8C code present |
| Hyperion XDP | Enforce network-flow blocklist decisions using XDP | Separate implementation present |
| Heki IPC | Hypervisor-Enforced Kernel Integrity communication bridge | Design concept only |
| Drawbridge Protocol | CPUID-based nonce verification for protected map mutations | Design concept only |

---

## Cross-Layer Signals (What Other Projects Expect)

The broader Sentinel Stack design originally considered a shared event interface for communicating VMI findings to network and runtime enforcement systems.

The following contracts are preserved as **proposed integration interfaces**. They are not verified, active interfaces in the current source snapshot.

### Hyperion XDP — Proposed Interface

| Field | Type | Description |
|:---|:---|:---|
| Map name | `vmi_alert_map` | Proposed pinned eBPF map |
| Key | `uint32_t` | Proposed process identifier |
| Value | Structured threat metadata | Proposed threat level and event context |

The existing Hyperion XDP implementation uses a separate `blocked_flows` map keyed by destination IPv4 address and port. It does not currently consume `vmi_alert_map`.

A future interface must bridge process attribution to network-flow identity before a network packet can be reliably associated with a VMI security event.

### Telos Runtime — Proposed Interface

| Field | Type | Description |
|:---|:---|:---|
| Endpoint | `localhost:8421/vmi/alert` | Earlier proposed gRPC endpoint |
| Payload | `{pid, threat_type, confidence}` | Proposed event information |
| Bridge helper | JSONL | Proposed transport representation |

The endpoint and schema should be treated as design references until an interoperable producer and consumer implementation are independently verified.

### Event Semantics

A future event should distinguish at least:

- Process identity and its PID namespace context.
- Guest identity and VM/session identifier.
- Event timestamp and clock domain.
- Detection reason and evidence source.
- Threat classification and confidence semantics.
- Network flow identity, if established.
- Requested enforcement action.
- Event validity and expiry.

A PID alone is not a globally unique process identity. It must be scoped to the relevant guest and process namespace.

---

## Existing Research Implementations

The current repository contains research code that is related to the larger attribution and enforcement problem. These implementations are independent of the proposed KVM/VMI architecture.

### Phase 8A: Process-to-Flow Attribution

**Location:** `research/phase8_attribution/`

This experiment explores propagating process-associated behavior metadata into network-flow records.

The current implementation contains:

- Process and behavior maps.
- Socket local storage for behavior tags.
- A `cgroup/connect4` attachment.
- A TC egress program.
- A flow attribution map.
- A userspace loader that creates worker processes and populates metadata.

The experiment demonstrates a prototype data path from userspace-supplied process metadata to socket-associated network-flow records.

The `sys_enter_connect` tracepoint path remains a placeholder; the active socket-association approach uses `cgroup/connect4`, which provides access to socket context.

**Limitations:** This is not a general-purpose process attribution system. Metadata is pre-populated by userspace, and no independent VMI-based process verification is performed.

### Phase 8B: Multiplexed Connection Falsification

**Location:** `research/phase8b_multiplex/`

This experiment investigates whether an identity attached at connection creation remains correct when multiple application requests share a persistent connection.

The experiment:

1. Associates a behavior identifier with a socket at connection time.
2. Generates request-specific test identifiers in an `X-Bid` HTTP header.
3. Observes outgoing packet payloads using TC egress.
4. Compares the socket-associated identifier with the request-specific identifier.
5. Emits events for userspace comparison.

The code tracks request index and socket reuse count to help localize attribution mismatches.

**Limitations:**

- Uses a custom plaintext test header.
- Searches a bounded packet payload rather than implementing TCP stream reassembly.
- Does not inspect encrypted HTTPS application data.
- Does not constitute a general-purpose protocol parser.
- The current snapshot lacks a complete reproducible build environment for this experiment.

### Phase 8C: Go HTTP Request Observability

**Location:** `research/phase8c_discovery/`

This experiment explores application-level request observability with eBPF uprobes attached to selected Go `net/http` methods.

The code attempts to inspect:

- Request pointers.
- Process and thread identifiers.
- HTTP method and host.
- Request context pointers.
- OpenTelemetry trace identifiers.

The design uses perf events to communicate observations to a userspace Go program.

**Limitations:**

- Relies on hardcoded Go runtime and structure offsets.
- Depends on implementation-specific calling conventions.
- Depends on internal OpenTelemetry structure layout.
- Does not establish compatibility across Go releases.
- Requires additional build and validation work before it can be treated as reproducible.

These three experiments are research components, not evidence of a completed VMI engine.

---

## Getting Started

### Prerequisites

The requirements depend on which part of the repository is being developed.

**For the proposed KVM/VMI architecture:**

- Linux host with KVM enabled.
- Supported virtualization hardware.
- Appropriate AMD-V/NPT or ARM virtualization capabilities, depending on the target.
- A suitable KVM/KVMI integration for the selected implementation.
- Guest kernel symbols or BTF/profile data for semantic introspection.
- An isolated nested virtualization test environment where supported.

These prerequisites describe the future VMI development environment; they do not imply that the current repository can build or run a complete VMI engine.

**For the existing Hyperion XDP component:**

- Linux with XDP support.
- Go 1.25 or a compatible toolchain for the checked-in Go module.
- Clang and BPF development headers.
- `libbpf` headers.
- Permissions to load BPF programs and attach XDP.

### Building Hyperion

The existing Hyperion subproject has a dedicated Makefile.

```bash
git clone https://github.com/nevinshine/sentinel-vmi.git
cd sentinel-vmi/enforcement/hyperion

# Build release BPF and userspace artifacts
make build-release

# Build with instrumentation enabled
make build-instrumented
```

The build invokes `bpf2go` to generate Go bindings for the XDP program and then compiles the userspace binaries.

### Running Hyperion

Load the XDP program on a selected network interface:

```bash
sudo ./bin/flowctl load eth0
```

Add a network destination to the blocklist:

```bash
sudo ./bin/flowctl add 192.0.2.10:443
```

Remove a network destination from the blocklist:

```bash
sudo ./bin/flowctl delete 192.0.2.10:443
```

Start the enforcement daemon after the XDP map has been pinned and the expected decision bus is available:

```bash
sudo ./bin/hyperiond
```

The daemon consumes `decision_bus.jsonl` and updates the pinned `hyperion_blocked_flows` map.

### Hyperion Tests

The Hyperion Makefile provides these integration-test targets:

```bash
sudo make test-ttl
sudo make test-saturation
```

Run them only in an isolated test environment with a suitable XDP-capable interface.

### Building the Phase 8 Research Experiments

The Phase 8 modules contain individual `go:generate` directives for BPF generation.

However, the current repository snapshot does not contain a consistent, complete set of supporting headers and build metadata for every research module. In particular, the Phase 8B module lacks its own `go.mod`, and the expected local header directories are not present in the checked-in tree.

The Phase 8C target directory also contains separate `main` functions in the same Go package, which requires correction before a conventional package build can succeed.

These experiments should therefore be treated as source-level research prototypes rather than a currently reproducible all-in-one build.

---

## Running Kernel Experiments Safely

> [!CAUTION]
> Hypervisor and kernel-level experiments can crash the guest or host. Do not test experimental memory-protection or virtualization-fault handling against a workstation host that contains important workloads or data.

The intended VMI development approach is to use an isolated virtualized environment with:

- Disposable guest images.
- Snapshots before experiments.
- Serial console access.
- Kernel debugging symbols.
- Host-side recovery access.
- A controlled test workload.
- Explicitly documented virtualization and hardware requirements.

A nested KVM VM is useful for many development and testing scenarios, but hardware virtualization support and nested virtualization availability must be verified on the actual environment.

The current repository does not provide the scripts or implementation needed to create and run the complete VMI engine described in the design.

---

## Project Structure

The following reflects the current source organization, not the earlier planned C daemon layout.

```text
sentinel-vmi/
├── .github/
│   └── workflows/
│       └── vmi-build.yml
│
├── deploy/
│   └── vagrant/
│       ├── Vagrantfile
│       └── vagrant-libvirt.xml
│
├── docs/
│   ├── complete-feature-spec.md
│   └── rebuild-roadmap.md
│
├── enforcement/
│   └── hyperion/
│       ├── bpf/
│       │   └── hyperion.bpf.c
│       ├── cmd/
│       │   ├── flowctl/
│       │   │   └── main.go
│       │   └── hyperiond/
│       │       └── main.go
│       ├── internal/
│       │   └── xdp/
│       │       └── loader.go
│       ├── pkg/
│       │   ├── bus/
│       │   ├── maps/
│       │   ├── model/
│       │   └── ttl/
│       ├── tests/
│       ├── Makefile
│       └── go.mod
│
├── research/
│   ├── phase8_attribution/
│   │   ├── cmd/
│   │   ├── internal/
│   │   │   └── bpf/
│   │   └── go.mod
│   │
│   ├── phase8b_multiplex/
│   │   ├── cmd/
│   │   └── internal/
│   │       └── bpf/
│   │
│   └── phase8c_discovery/
│       ├── cmd/
│       │   └── target/
│       ├── internal/
│       │   └── bpf/
│       └── go.mod
│
├── .gitignore
└── README.md
```

The repository also currently contains generated build artifacts and Vagrant machine state. These should be treated as local development data rather than source files. In particular, generated machine state and credentials must not be tracked in the public repository.

---

## Engineering Phases

The following sections preserve the original longer-term architecture and research concepts.

**The distinction is important:** these are design and research proposals, not verified implementation milestones. The phase numbering is inherited from earlier project planning and does not establish that all intervening phases were implemented.

<details>
<summary><b>Phase 1: Raw Memory Introspection</b> — Read guest memory through KVM</summary>

Design objectives:

- KVM file descriptor and VM session management.
- KVMI API setup and session negotiation where supported.
- Guest physical memory access.
- Guest virtual-to-physical translation.
- KVM memory-slot resolution for guest physical memory.
- VM pause/resume and safe resource cleanup.
- Support for retry handling and bounded memory reads.

Acceptance criteria:

- Establish a reproducible introspection session.
- Read a known guest physical memory region and compare it with an independent guest-side reference.
- Validate address translation against controlled test mappings.
- Verify error handling for invalid and unmapped regions.

</details>

<details>
<summary><b>Phase 2: Memory Layout Parsing</b> — Interpret kernel structures from raw memory</summary>

Design objectives:

- BTF-first offset discovery.
- Kernel profile identification.
- Validated fallback offsets where needed.
- `init_task` resolution.
- Process-list traversal through guest memory.
- PID, TGID, PPID, `comm`, `mm`, files, namespaces, and flags extraction.
- Credential and capability interpretation.
- Process ancestry reconstruction.

Potential analysis:

- Detect differences between externally reconstructed process state and guest-reported state.
- Examine privilege transitions.
- Identify inconsistent process relationships.
- Investigate hidden executable regions and suspicious memory mappings.

Acceptance criteria:

- Validate structure offsets against controlled kernel builds.
- Test at least two guest kernel versions.
- Compare reconstructed process state against independently collected guest state.
- Document limitations caused by kernel configuration and version differences.

</details>

<details>
<summary><b>Phase 3: NPT Guard</b> — Hardware protection of selected guest memory</summary>

Design objectives:

- Identify the physical backing of selected guest memory regions.
- Establish protection policies in the appropriate virtualization layer.
- Investigate read-only protection of sensitive data pages.
- Develop a controlled virtualization-fault path.
- Classify faults using reliable architectural context.
- Restore protection after permitted modifications.
- Establish a repeatable integrity baseline.

Potential protection targets:

- `sys_call_table`.
- Selected kernel text regions.
- IDT and GDT structures.
- Other carefully selected integrity-sensitive regions.

Acceptance criteria:

- Demonstrate that a controlled guest write produces the expected virtualization event.
- Verify that protection remains effective after permitted operations.
- Verify correct fault handling and guest recovery.
- Test false-positive and fault-classification scenarios.
- Measure overhead under controlled workloads.

</details>

<details>
<summary><b>Phase 4: Cross-Layer Bridge</b> — Connect trusted VMI findings to external enforcement</summary>

Design objectives:

- Define a structured event schema.
- Provide a reliable producer-side event pipeline.
- Associate VM, process, and flow identifiers.
- Add deduplication and event expiry semantics.
- Define policy delivery and failure recovery.
- Explore integration with Hyperion XDP and runtime enforcement systems.

Potential integrations:

- Hyperion XDP network-flow decisions.
- Telos Runtime policy updates.
- Sentinel Runtime security responses.
- Other independently validated enforcement consumers.

Acceptance criteria:

- Demonstrate event delivery using a defined schema.
- Verify correct process and flow attribution.
- Demonstrate safe handling of duplicate, stale, and malformed events.
- Verify deterministic enforcement behavior with an isolated test consumer.

</details>

<details>
<summary><b>Phase 5: Advanced Introspection</b> — Expand guest-kernel structural coverage</summary>

Potential research areas:

- Network socket structure traversal.
- Hidden socket detection.
- Filesystem metadata inspection.
- Kernel module list consistency.
- Detection of selected hidden or modified kernel structures.
- Hypervisor and host-side monitoring hardening.

These features require independent validation for every supported kernel version and data structure.

</details>

<details>
<summary><b>Phase 6: Telos Integration</b> — Explore cross-boundary execution policy</summary>

Long-term research direction:

- Explore a shared execution-policy representation across userspace, guest-kernel, and virtualization layers.
- Investigate how higher-level execution intent could inform lower-level enforcement.
- Define policy consistency between multiple enforcement layers.
- Explore formal validation of policy transformations.
- Establish fail-closed behavior only where the architecture can safely guarantee it.

This phase remains a future integration direction, not an existing Telos compilation target.

</details>

### Long-Horizon Research Concepts

The following concepts were part of the earlier Sentinel design and are retained for research continuity. They are exploratory mathematical and systems-design ideas; no implementation or experimental validation is implied by their inclusion.

<details>
<summary><b>Phase 15: Execution Authority Attribution</b> — Causal mapping of semantic lineage</summary>

Proposed concepts:

- `struct execution_authority` to represent execution identity and associated capabilities.
- Model capability changes such as `CAP_NAMESPACE_TRANSITION` and `CAP_PTRACE_FOREIGN`.
- Track changes in execution authority over time.
- Investigate temporal capability drift and topology anomalies.
- Explore the relationship between external memory evidence and execution lineage.

Research question:

How can an external observer distinguish an expected capability transition from an execution-context change that indicates suspicious privilege or authority manipulation?

</details>

<details>
<summary><b>Phase 16: Distributed Semantic Coherence</b> — System-wide execution relationships</summary>

Proposed concepts:

- `struct semantic_field` as a representation of relationships between execution entities.
- Track capability pressure, authority distribution, and centralization.
- Investigate temporal state variables such as `semantic_inertia` and `semantic_temperature`.
- Explore a bounded update model based on a `semantic_epoch`.
- Distinguish local execution consistency from system-wide structural consistency.

Research question:

Can distributed execution relationships reveal anomalies that are not visible when each process is analyzed independently?

</details>

<details>
<summary><b>Phase 17: Semantic Conservation & Field Closure</b> — Consistency constraints for authority changes</summary>

Proposed concepts:

- `conservation_delta` as a measure of unexpected changes in modeled authority.
- `authority_mass` as a conceptual quantity associated with execution authority.
- `authority_curvature` as a representation of changes across execution relationships.
- Explore state classifications such as `FIELD_COHERENT`, `FIELD_COLLAPSING`, and `FIELD_IRRECOVERABLE`.
- Investigate whether authority transitions can be represented using explicit accounting rules.

These are proposed model variables, not established physical quantities or formally proven security invariants.

</details>

<details>
<summary><b>Phase 18: Predictive Semantic Collapse</b> — Counterfactual topology projections</summary>

Proposed concepts:

- `struct semantic_trajectory` to represent the evolution of execution relationships.
- `trajectory_curvature` as a candidate measure of changing divergence.
- `escape_velocity` as a conceptual measure of structural change.
- Investigate whether observed state trajectories can provide early warning of structural instability.
- Examine the effect of observation and intervention on the observed system.

Research question:

Can a bounded predictive model detect changes in execution topology before a conventional integrity violation becomes observable?

</details>

<details>
<summary><b>Phase 19: Counterfactual Stabilization Theory</b> — Minimum-impact intervention</summary>

Proposed concepts:

- Compare possible intervention strategies before applying a policy.
- Investigate candidate actions such as Observe, Throttle, Quarantine, and Freeze.
- `intervention_minimality` as a conceptual cost measure.
- `recovery_integrity` as a recovery constraint.
- Study whether more restrictive actions introduce unnecessary operational disruption.

The original design called this a counterfactual stabilization model. It remains a research proposal and does not currently perform live counterfactual replay or autonomous intervention.

</details>

<details>
<summary><b>Phase 20: Autonomous Equilibrium Steering</b> — Multi-timescale policy evaluation</summary>

Proposed concepts:

- A fast path for immediate virtualization and integrity events.
- A slower path for evaluating longer-term system behavior.
- Separate low-latency enforcement from computationally expensive analysis.
- Investigate stability conditions and policy deadzones.
- Explore classifications such as `ATTRACTOR_HEALTHY` and `ATTRACTOR_PARASITIC`.
- Evaluate recovery paths without allowing the monitor to introduce unacceptable additional instability.

These control-loop ideas require explicit cost, stability, and safety models before any autonomous behavior can be justified.

</details>

<details>
<summary><b>Phase 21: Semantic Phase Mechanics & Criticality</b> — Structural stability research</summary>

Proposed concepts:

- Study changes between relatively stable and highly dynamic execution topologies.
- Investigate phase-transition hysteresis to reduce policy oscillation.
- Explore temporal measures of intervention cost.
- Investigate semantic compressibility as a possible structural-response measure.
- Maintain topology fingerprints for evaluating repeated intervention outcomes.
- Distinguish changes caused by adversarial behavior from ordinary system reconfiguration.

The labels `PHASE_ORDERED` and `PHASE_TURBULENT` are conceptual research states, not current detector outputs.

</details>

<details>
<summary><b>Phase 22: Semantic Reconfiguration Mechanics</b> — Adaptive topology governance</summary>

Proposed concepts:

- Explore Geometric Execution Dynamics as a model for changes across authority, namespace, and execution relationships.
- Investigate anisotropic compressibility across different execution dimensions.
- Model changes in structural energy through a proposed Phase Energy Tensor.
- Explore latent structural strain and its relationship with observable behavior.
- Attach temporal information to topology fingerprints.
- Study localized observer effects and the cost of persistent monitoring.

The proposed model must be made measurable and falsifiable before its terminology can be treated as a concrete security mechanism.

</details>

<details>
<summary><b>Phase 23: Ecological Regeneration & Evolution Mechanics</b> — Runtime semantic ecology research</summary>

Proposed concepts:

- Model collections of execution entities as evolving systems.
- Investigate emergent ecosystem boundaries.
- Explore recovery of previously compromised execution relationships.
- Represent accumulated recovery constraints through `recoverable_debt`.
- Study different forms of latent structural instability.
- Investigate Semantic Fibrosis and the relationship between repeated interventions and persistent structural changes.
- Explore cross-coupling between adaptation, convergence, and fragmentation.

This is a conceptual extension of the earlier topology research, not a completed runtime ecology engine.

</details>

<details>
<summary><b>Phase 24: Teleological Alignment</b> — Temporal evolution and lineage</summary>

Proposed concepts:

- Study the difference between expected and observed execution evolution.
- `teleological_integral` as a proposed path-integrated divergence measure.
- Compare `observed_drift` with `expected_drift` from an `origin_epoch`.
- Investigate long-term structural changes and their relationship with execution lineage.
- Explore irreversible topology remodeling.
- Study multiple conceptual energy reservoirs and constrained energy exchange.
- Investigate semantic speciation and ecological bifurcation.
- Model global relationships through an Ecological Graph.

Terms such as teleological drift are conceptual model variables and do not imply that execution intent can currently be inferred or proven.

</details>

<details>
<summary><b>Phase 25: Strategic Evolutionary Dynamics</b> — Adversarial adaptation research</summary>

Proposed concepts:

- Model an adversary that adapts to monitoring and stabilization strategies.
- Replace informal intent descriptions with measurable strategic utility variables.
- Investigate concealment, propagation, and authority retention as modeled objectives.
- `adversarial_efficiency` as a proposed measure of persistent structural stability under intervention pressure.
- Investigate the modeled cost of camouflage.
- Study interactions at both pairwise and system-wide levels.
- Evaluate whether an observer's predictability can itself become an attack surface.

This phase proposes an adversarial model for security research; it does not provide a demonstrated adversary-optimization engine.

</details>

<details>
<summary><b>Phase 26: Field-Adaptive Strategic Dynamics</b> — Adaptation of detection boundaries</summary>

Proposed concepts:

- Investigate how an adversarial execution environment might adapt the conditions under which it is observed.
- `semantic_resource_field` as a representation of constrained adaptive resources.
- Counterfactual alignment simulation using a bounded `counterfactual_manifold`.
- Investigate `entropy_authenticity` as a potential way to distinguish genuine behavioral change from engineered turbulence.
- Study strategic equilibrium and cooperative concealment.
- Model the effect of monitoring interventions on future observability through `regulator_embedding`.

This is a theoretical extension of the prior adversarial model and requires explicit operational definitions and validation.

</details>

<details>
<summary><b>Phase 27: Constitutional Runtime Governance</b> — Uncertainty-bounded policy</summary>

Proposed concepts:

- Move away from assuming that every execution state can be classified with certainty.
- Investigate `semantic_dark_region` as a representation of unresolved or unobservable state.
- Study adaptive transparency and information leakage.
- `concealment_information_cost` as a candidate cost model for adversarial mimicry.
- `observability_field` as a representation of the effect of intervention on future monitoring capability.
- `constitutional_constraint` as a proposed limit on how aggressively a monitor may intervene.
- Favor bounded and recoverable policy changes under irreducible uncertainty.

The intended principle is that a monitoring and enforcement system must account for the disruption introduced by its own actions.

These constraints are research objectives, not mathematical guarantees currently provided by Sentinel VMI.

</details>

---

## Architecture and Interoperability Matrix

The following matrix illustrates the intended relationship between the different Sentinel projects. It describes architectural roles, not verified end-to-end integration.

| Execution Layer | Component | Primary Technology | Intended Objective |
|:---|:---|:---|:---|
| Hypervisor | `sentinel-vmi` | KVM / AMD-V / ARMv8 EL2 | External guest-memory introspection and integrity monitoring |
| Compile Time | `sentinel-cc` | LLVM / Policy-Carrying Code | Compile-time syscall metadata and policy enforcement research |
| Guest / Host Runtime | `telos-runtime` | eBPF / LSM | Runtime execution and kernel-policy research |
| Runtime | `sentinel-runtime` | Seccomp / eBPF-LSM | Process-level runtime security |
| Network | `hyperion-xdp` | XDP / eBPF | Network-flow enforcement |
| Attribution Research | Sentinel VMI Phase 8 | eBPF / Go uprobes | Process, socket, flow, and request attribution experiments |

The components have separate repositories and independent implementation maturity. The matrix should not be interpreted as proof that a unified enforcement pipeline is operational.

---

## Research and Development Priorities

The most useful next steps for Sentinel VMI are to make the intended architecture reproducible and independently testable.

| Priority | Work Item | Expected Evidence |
|:---:|:---|:---|
| 1 | Establish the target KVM/KVMI environment | Reproducible host and guest configuration |
| 2 | Restore a minimal external guest-memory reader | Known-address read tests and error handling |
| 3 | Implement guest address translation | Translation tests against controlled mappings |
| 4 | Validate guest structure parsing | Cross-version BTF/profile validation |
| 5 | Investigate NPT/Stage-2 protection | Controlled write-fault experiments |
| 6 | Establish a structured event producer | Schema tests and lifecycle semantics |
| 7 | Integrate external enforcement | Reproducible end-to-end tests |
| 8 | Evaluate performance and reliability | Baselines, overhead measurements, and failure analysis |

The research prototypes under Phase 8 can continue independently while the VMI architecture is rebuilt.

---

## Testing and Continuous Integration

The repository includes a GitHub Actions workflow at:

```text
.github/workflows/vmi-build.yml
```

The workflow currently expects root-level commands such as:

```bash
make clean
make
make test-unit
```

However, the current repository does not contain a root Makefile, a root-level VMI daemon, or the referenced root-level test target.

Consequently, the current workflow does not establish that Sentinel VMI builds successfully. The inspected workflow run failed during its VMI daemon build step, and later test and kernel-build steps were skipped.

### Existing Hyperion Tests

The Hyperion subproject contains:

```text
enforcement/hyperion/tests/
├── test_saturation.sh
└── test_ttl_recovery.sh
```

These scripts exercise the Hyperion dataplane and its cleanup behavior. They are not tests of KVM-based memory introspection or protected guest memory.

### Required VMI Validation

A future VMI CI pipeline should distinguish between tests that can run on ordinary hosted runners and tests requiring virtualization support.

**Ordinary CI tests:**

- Build and static checks.
- Address translation unit tests using controlled test data.
- Parser tests against captured kernel metadata.
- Event schema validation.
- Fault-classification unit tests.

**Virtualization integration tests:**

- KVM capability detection.
- Guest VM creation.
- External guest-memory reads.
- Guest kernel structure reconstruction.
- Controlled protected-page write attempts.
- Fault classification and guest recovery.
- Event delivery to an isolated enforcement consumer.

The virtualization-dependent suite should be explicitly skipped or marked unavailable when the runner cannot provide the required hardware and kernel facilities. A successful ordinary build must not be reported as successful NPT or VMI validation.

---

## Security Considerations and Limitations

Sentinel VMI is an experimental research project and is not a production hypervisor security product.

The main limitations of the current source snapshot are:

- A complete KVM/KVMI guest introspection engine is not present.
- External guest physical memory access is not implemented in the current source tree.
- Guest process-list reconstruction is not implemented.
- AMD NPT and ARM Stage-2 memory protection are design objectives.
- A virtualization `#NPF` fault-handling engine is not present.
- The proposed shared VMI alert interface is not implemented.
- Process-to-flow and request-level attribution experiments are limited prototypes.
- Hyperion is a separate XDP blocklist implementation, not a VMI-integrated policy engine.
- The Phase 8 research modules do not yet have a consistent, complete build environment.
- The GitHub Actions workflow still refers to a root daemon and build targets that are absent.

All experiments involving kernel execution, BPF, KVM, or hypervisor memory protection should use isolated, disposable environments.

---

## License

A top-level `LICENSE` file is not currently present in the repository.

The project-wide license should be explicitly established before the repository is presented as having a particular license. Individual source-file license declarations do not, by themselves, establish a single repository-wide license.

---

<p align="center">
  <b>Sentinel VMI</b><br>
  <em>Because the guest's trust boundary should not define the limits of its observation.</em>
</p>
