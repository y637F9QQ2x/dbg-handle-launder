# dbg-handle-launder

Debug object handle laundering BOF. Uses the Windows kernel debug subsystem to turn a minimal-privilege process handle (`PROCESS_SUSPEND_RESUME`, 0x0800) into a process handle with access mask `0x12367b` and a thread handle with access mask `0x121c7b`. These masks are subsets of `PROCESS_ALL_ACCESS` and `THREAD_ALL_ACCESS`, not the full masks; the process mask includes `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD` and `PROCESS_DUP_HANDLE`. The escalated handles are created in the caller's own handle table, so a driver's `ObRegisterCallbacks` handle callback still receives them and can remove rights; the conversion does not hide them from such a callback. The BOF then attempts to deliver a shellcode payload into the target through a shared section. It does not start the mapped code.

## How It Works

dbg-handle-launder chains three behaviors in the kernel debug subsystem to produce escalated process and thread handles. These handles still pass through `ObRegisterCallbacks` handle callbacks, because they are created in the caller's own handle table:

1. **NtDebugActiveProcess requires only PROCESS_SUSPEND_RESUME (0x0800).**
   The initial NtOpenProcess call requests only this minimal access mask. EDR kernel callbacks registered via ObRegisterCallbacks see only 0x0800 at handle creation time, well below any threshold that would trigger handle stripping or alerting.

2. **DbgkpOpenHandles creates the escalated handles with KernelMode access mode.**
   When NtWaitForDebugEvent dequeues the CREATE_PROCESS debug event, the kernel internally calls DbgkpOpenHandles. This function calls ObOpenObjectByPointer with AccessMode set to KernelMode and requests 0x12067b for the process handle and 0x12007b for the initial thread handle. KernelMode skips the access check against the target's security descriptor, so the requested rights are granted without that check. The process and thread open routines then add the limited-information rights, so the delivered handles have 0x12367b and 0x121c7b. The handles are delivered to user mode in the DBGUI_WAIT_STATE_CHANGE structure. Because they go into the caller's own handle table (not the kernel handle table), ObpCreateHandle still invokes the pre-operation ObRegisterCallbacks callbacks for them, and a callback can remove rights.

3. **The debug syscalls have no ETW-TI event of their own.**
   NtCreateDebugObject, NtDebugActiveProcess, NtWaitForDebugEvent, NtDebugContinue, NtSetInformationDebugObject, and NtRemoveProcessDebug have no ETW-TI event of their own, and the debug path does not call EtwTiLogReadWriteVm. The debug path does reach the suspend and resume code, which writes FREEZE_PROCESS, THAW_PROCESS and RESUME_THREAD events when the target has process or thread suspend and resume logging turned on. On a target without that logging, the attach-escalate-detach sequence produces no ETW-TI event; the section delivery step produces MAPVIEW_REMOTE.

After obtaining the escalated process handle (mask 0x12367b), the BOF:

- Cleans up debug state first: sets KillOnExit to FALSE via NtSetInformationDebugObject, detaches via NtRemoveProcessDebug, and closes the debug object. After cleanup, NtQueryInformationProcess(ProcessDebugPort) on the target returns NULL. No debug state remains.
- Creates a shared section with MaximumProtection set to PAGE_EXECUTE_READ.
- Attempts to map an RW view locally to write the shellcode payload. A writable view is not compatible with a PAGE_EXECUTE_READ section, so as published this local map is refused and the delivery does not complete; for both views to map, the section's maximum protection has to be PAGE_EXECUTE_READWRITE.
- Maps an RX view into the target process using the escalated handle. No single view is ever both writable and executable (W^X).
- Does not start the mapped code.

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
| None from `WRITEVM_REMOTE` | N/A | The payload is not written to the remote process with NtWriteVirtualMemory. The code issues one NtWriteVirtualMemory call on the escalated handle with a length of zero (a handle probe). |
| None from `PROTECTEXECVM` | N/A | No NtProtectVirtualMemory call. The remote mapping is created as RX from the start via section MaximumProtection. |
| None from `SetContextThread` | N/A | No thread context manipulation. |
| None from `QueueApcThread` | N/A | No APC queuing. |
| `MapViewRemote` | NtMapViewOfSection into target process | On a target without suspend and resume logging, **this is the only ETW-TI event generated.** The remote RX section mapping fires MapViewRemote. This event has lower monitoring priority than the five events above. |

The six debug subsystem APIs (NtCreateDebugObject, NtDebugActiveProcess, NtWaitForDebugEvent, NtDebugContinue, NtSetInformationDebugObject, NtRemoveProcessDebug) have **no ETW-TI event of their own**. The debug path's only ETW-TI events are the FREEZE_PROCESS, THAW_PROCESS and RESUME_THREAD events written by the suspend and resume code it calls, and only when the target has suspend and resume logging turned on.

### Minifilter IRPs generated

| IRP | Operation | Notes |
|-----|-----------|-------|
| None | N/A | This BOF performs no file I/O. All operations are in-memory (process handles, debug objects, section objects, virtual memory mappings). No minifilter IRPs are generated. |

### Kernel callbacks triggered

| Callback | Triggered | Notes |
|----------|-----------|-------|
| `ObRegisterCallbacks` (process) | Yes | Two process-handle creates for the target. The initial NtOpenProcess shows `PROCESS_SUSPEND_RESUME` (0x0800). The escalated handle created by DbgkpOpenHandles (mask `0x12367b`) **also** reaches the handle callbacks, because it goes into the caller's own handle table; KernelMode skips the access check, not the callback. |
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
| Target process (escalated) | `0x12367b` (subset of PROCESS_ALL_ACCESS) | Returned by DbgkpOpenHandles. Reaches the handle callbacks like any user-table handle. Used for remote section mapping, closed after operation. |
| Target thread (escalated) | `0x121c7b` (subset of THREAD_ALL_ACCESS) | Returned by DbgkpOpenHandles. Stored and closed after operation; the section mapping uses only the process handle. |
| Section object | `SECTION_ALL_ACCESS` (0x000F001F) | Created for W^X mapping, closed after both views are established. |

The detail that matters: the escalated handles (process mask `0x12367b`, thread mask `0x121c7b`) are created inside the kernel by DbgkpOpenHandles with KernelMode access mode. KernelMode skips the access check against the target's security descriptor, not the handle callbacks. Because the handles go into the caller's own handle table and not the kernel handle table, ObpCreateHandle still invokes the pre-operation ObRegisterCallbacks callbacks for them, and a callback can remove rights. The kernel ignores rights removed by a callback only for a kernel handle (OBJ_KERNEL_HANDLE), which these are not.

### Hook evasion status

| Layer | Status |
|-------|--------|
| User-mode ntdll hooks | **Evaded** via indirect syscalls (Hell's Hall + gadget within ntdll). |
| Return address validation | **Spoofed** via `spoof.h` trampoline. Return address on the stack points within ntdll. |
| Kernel ETW-TI | **Mostly avoided by design.** On a target without suspend and resume logging only MapViewRemote fires; with that logging on, freeze, thaw and resume events also fire. The debug syscalls have no TI event of their own. |
| Kernel ETW call stack collection | **Not evaded.** Kernel-side stack capture (Elastic Security Labs) sees the true caller. User-mode spoofing does not affect this. |
| ObRegisterCallbacks handle stripping | **Not avoided.** The initial handle shows only PROCESS_SUSPEND_RESUME, but the escalated handle (mask 0x12367b) still reaches the handle callbacks, which can remove rights from it. KernelMode skips only the access check, not the callback. |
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
| Handle access mask escalation pattern | **No known rule** | I know of no public Sigma rule that correlates a low-mask NtOpenProcess with a later escalated handle from the debug subsystem. The escalated handle (mask 0x12367b), held in the same handle table as a 0x0800 open to the same target, is a forensic indicator, and a kernel handle callback observes its creation. |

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
