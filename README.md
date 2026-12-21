# dbg-handle-launder

Debug object handle laundering BOF for remote code execution. Exploits the Windows kernel debug subsystem to escalate a minimal-privilege process handle into PROCESS_ALL_ACCESS and THREAD_ALL_ACCESS handles that are invisible to EDR handle-stripping callbacks, then uses the escalated handles to map and execute a shellcode payload in the target process.

## How It Works

dbg-handle-launder chains three under-documented behaviors in the kernel debug subsystem to produce escalated process and thread handles that never pass through ObRegisterCallbacks:

1. **NtDebugActiveProcess requires only PROCESS_SUSPEND_RESUME (0x0800).**
   The initial NtOpenProcess call requests only this minimal access mask. EDR kernel callbacks registered via ObRegisterCallbacks see only 0x0800 at handle creation time, well below any threshold that would trigger handle stripping or alerting.

2. **DbgkpOpenHandles creates kernel-mode handles that skip ObRegisterCallbacks.**
   When NtWaitForDebugEvent dequeues the CREATE_PROCESS debug event, the kernel internally calls DbgkpOpenHandles. This function calls ObOpenObjectByPointer with AccessMode set to KernelMode and requests PROCESS_ALL_ACCESS for the process handle and THREAD_ALL_ACCESS for the initial thread handle. Because the access mode is KernelMode, the ObpCreateHandle path skips ObRegisterCallbacks post-create notifications entirely. The escalated handles are delivered to user mode in the DBGUI_WAIT_STATE_CHANGE structure without any EDR callback ever observing their creation.

3. **The debug subsystem is not instrumented by ETW-TI.**
   NtCreateDebugObject, NtDebugActiveProcess, NtWaitForDebugEvent, NtDebugContinue, NtSetInformationDebugObject, and NtRemoveProcessDebug do not appear in the ETW-TI instrumented syscall table. The kernel debug subsystem does not call EtwTiLogReadWriteVm or any other TI logging function. The entire attach-escalate-detach sequence produces zero ETW-TI events.

After obtaining the escalated PROCESS_ALL_ACCESS handle, the BOF:

- Creates a shared section with MaximumProtection set to PAGE_EXECUTE_READ (strict W^X).
- Maps an RW view locally, writes the shellcode payload, then unmaps the local view.
- Maps an RX view into the target process using the escalated handle.
- Cleans up debug state: sets KillOnExit to FALSE via NtSetInformationDebugObject, detaches via NtRemoveProcessDebug, and closes the debug object. After cleanup, NtQueryInformationProcess(ProcessDebugPort) on the target returns NULL. No debug state remains.

## Usage

### Cobalt Strike

```
beacon> inline-execute /path/to/dbg_handle_launder.x64.o <pid> <shellcode>
```

Arguments are packed in Cobalt Strike's standard format:
- Argument 1 (int): target process ID
- Argument 2 (b-binary): shellcode payload

### COFFLoader64

```
COFFLoader64.exe go dbg_handle_launder.x64.o <pid> <shellcode_hex>
```

### cli4bofs

```
cli4bofs exec dbg_handle_launder.x64.o <pid> <shellcode_hex>
```

### No-argument guard

Running with no arguments on either loader exits cleanly with exit code 0 and prints `no args`. No crash, no access violation.

## Arguments

| # | Type | Description |
|---|------|-------------|
| 1 | int | Target process ID. Must be a running process accessible to the current token. |
| 2 | b-binary | Shellcode payload. Raw bytes, maximum 1 MB. |

## OPSEC Profile

### Syscall discipline

- All NT API calls dispatched via **indirect syscalls** (Hell's Hall SSN resolution + `syscall;ret` gadget within ntdll).
- **Return address spoofing** via naked x64 trampoline (`spoof.h`). The spoofed return address points to a legitimate `ret` gadget within ntdll.
- Non-syscall APIs (RtlAllocateHeap, RtlFreeHeap, GetProcessHeap) resolved by DJB2 hash from the PEB export table walk.

### Module/export resolution

- PEB walk + DJB2 hash for all module and export lookups. **Zero plaintext API name or DLL name strings** in the COFF object.
- No DFR symbols (`NTDLL$...`, `KERNEL32$...`, `KERNELBASE$...`) in the COFF symbol/relocation tables.
- COFF stripped with `objcopy --strip-unneeded`.
- `.rdata` contains only terse error messages (`no args`, `bad pid`, `no payload`, `too large`, `module resolve`, `API resolve`), short error codes (`e1`-`e10`), and the success format string.

### ETW-TI kernel events generated

| Event | Triggering operation | Notes |
|-------|---------------------|-------|
| None from `ALLOCVM_REMOTE` | N/A | No remote memory allocation. The shared section is mapped, not allocated. |
| None from `WRITEVM_REMOTE` | N/A | Shellcode is written to the **local** RW mapping. No NtWriteVirtualMemory on the remote process for the payload. |
| None from `PROTECTEXECVM` | N/A | No NtProtectVirtualMemory call. The remote mapping is created as RX from the start via section MaximumProtection. |
| None from `SetContextThread` | N/A | No thread context manipulation. |
| None from `QueueApcThread` | N/A | No APC queuing. |
| `MapViewRemote` | NtMapViewOfSection into target process | **This is the only ETW-TI event generated.** The remote RX section mapping fires MapViewRemote. This event has lower monitoring priority than the five events above. |

The debug subsystem APIs (NtCreateDebugObject, NtDebugActiveProcess, NtWaitForDebugEvent, NtDebugContinue, NtSetInformationDebugObject, NtRemoveProcessDebug) are **not instrumented by ETW-TI** and produce zero TI events.

### Minifilter IRPs generated

| IRP | Operation | Notes |
|-----|-----------|-------|
| None | N/A | This BOF performs no file I/O. All operations are in-memory (process handles, debug objects, section objects, virtual memory mappings). No minifilter IRPs are generated. |

### Kernel callbacks triggered

| Callback | Triggered | Notes |
|----------|-----------|-------|
| `ObRegisterCallbacks` (process) | Yes | At the initial NtOpenProcess call. Access mask: `PROCESS_SUSPEND_RESUME` (0x0800) only. The escalated PROCESS_ALL_ACCESS handle created by DbgkpOpenHandles does **not** trigger ObRegisterCallbacks because it is opened with KernelMode access mode. |
| `ObRegisterCallbacks` (section) | Yes | At NtMapViewOfSection for the remote mapping. Standard section-mapping callback. |
| `PsSetCreateProcessNotifyRoutine` | No | No process creation. |
| `PsSetCreateThreadNotifyRoutine` | No | No thread creation. |
| `PsSetLoadImageNotifyRoutine` | No | No image loading (section is SEC_COMMIT, not SEC_IMAGE). |
| `CmRegisterCallbackEx` | No | No registry operations. |

### Handle access masks

| Handle | Access mask | Hold duration |
|--------|-------------|---------------|
| Target process (initial) | `PROCESS_SUSPEND_RESUME` (0x0800) | Opened at the start, closed after debug detach. |
| Debug object | `DEBUG_ALL_ACCESS` (0x001F) | Created for attach, closed after detach. |
| Target process (escalated) | `PROCESS_ALL_ACCESS` (0x001FFFFF) | Returned by DbgkpOpenHandles. Never seen by ObRegisterCallbacks. Used for remote section mapping, closed after operation. |
| Target thread (escalated) | `THREAD_ALL_ACCESS` (0x001FFFFF) | Returned by DbgkpOpenHandles. Available for callback triggering. Closed after operation. |
| Section object | `SECTION_ALL_ACCESS` (0x000F001F) | Created for W^X mapping, closed after both views are established. |

The critical detail: the escalated PROCESS_ALL_ACCESS and THREAD_ALL_ACCESS handles are created inside the kernel by DbgkpOpenHandles with KernelMode access mode. ObRegisterCallbacks post-create notifications are skipped for KernelMode callers, so EDR handle-stripping callbacks never observe these handles.

### Hook evasion status

| Layer | Status |
|-------|--------|
| User-mode ntdll hooks | **Evaded** via indirect syscalls (Hell's Hall + gadget within ntdll). |
| Return address validation | **Spoofed** via `spoof.h` trampoline. Return address on the stack points within ntdll. |
| Kernel ETW-TI | **Mostly avoided by design.** Only MapViewRemote fires. The debug subsystem APIs are not TI-instrumented. |
| Kernel ETW call stack collection | **Not evaded.** Kernel-side stack capture (Elastic Security Labs) sees the true caller. User-mode spoofing does not affect this. |
| ObRegisterCallbacks handle stripping | **Avoided for the escalated handles.** The initial handle shows only PROCESS_SUSPEND_RESUME. The escalated handles are created with KernelMode access mode and never pass through the callback. |
| Kernel anti-debug checks | **Clean.** Debug state is fully removed before the payload is mapped. ProcessDebugPort returns NULL after detach. |

### Sigma rule mappings

| Rule / Detection logic | Applicability | Notes |
|------------------------|---------------|-------|
| NtOpenProcess with suspicious access mask | **Low signal** | Access mask is 0x0800 (PROCESS_SUSPEND_RESUME), which is legitimate for debuggers and performance tools. |
| Debug object creation | **Applicable** | NtCreateDebugObject is uncommon outside developer tooling. Rules monitoring debug object syscalls will flag this. |
| NtDebugActiveProcess on non-child process | **Applicable** | Attaching a debugger to an existing process is a known technique marker. However, the debug state is removed before any payload operation. |
| ProcessDebugPort check (anti-debug) | **Not applicable after cleanup** | The BOF detaches cleanly. Post-operation queries show no debug port. |
| Shared section with EXECUTE protection | **Applicable** | SEC_COMMIT sections with PAGE_EXECUTE_READ MaximumProtection are uncommon in normal application behavior. |
| Remote NtMapViewOfSection | **Applicable** | MapViewRemote ETW-TI fires and is monitored by most EDR products. However, it carries lower priority than ALLOCVM_REMOTE or WRITEVM_REMOTE. |
| Unbacked executable memory | **Not applicable to payload** | The remote mapping is MEM_MAPPED (section-backed), not MEM_PRIVATE. The BOF code itself runs on the beacon's heap (MEM_PRIVATE + PAGE_EXECUTE_READ), which is a structural property of all BOFs. |
| Handle access mask escalation pattern | **No known rule** | No public Sigma rule correlates a low-mask NtOpenProcess followed by an escalated handle from the debug subsystem. The escalated handle is not visible to user-mode telemetry. |

### Memory residue

- Syscall table (`SC_TABLE`) and API function pointer table (`g_api`) are zeroed after use.
- No plaintext API name or DLL name strings in the COFF `.rdata` section (all resolution by DJB2 hash).
- DFR symbols stripped from the COFF object.
- `cli4bofs` EAX zeroing via `volatile int g_init` pattern.

## Compatibility

- **OS**: Windows 10 20H1 (build 19041+) and all Windows 11 builds. The debug subsystem APIs used (NtCreateDebugObject, NtDebugActiveProcess, NtWaitForDebugEvent, etc.) are stable across these versions. DbgkpOpenHandles behavior (KernelMode ObOpenObjectByPointer) is consistent.
- **Architecture**: x64 only. The BOF prints `x64 only` and exits cleanly on x86.
- **Loaders**: Tested on TrustedSec COFFLoader64 and cli4bofs. Both produce exit code 0 with no arguments (null-args guard).

## Build

Requires MinGW-w64 (x86_64-w64-mingw32-gcc).

```
make            # Build dbg_handle_launder.x64.o
make verify     # Check for CRT helpers, DFR symbols, sensitive strings
make clean      # Remove build artifacts
```

The Makefile applies `objcopy --strip-unneeded` automatically.


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
