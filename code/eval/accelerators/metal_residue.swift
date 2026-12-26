// What a process can find of an earlier process's GPU memory on a Mac (ADR-089).
//
//   swiftc -O metal_residue.swift -o metal_residue && ./metal_residue
//
// One process fills GPU memory with a marker and exits. The next allocates the
// same amount, reads it before writing, and counts the marker. Only counts are
// printed, never contents: the memory could hold somebody else's data.
//   buffer       private GPU buffers
//   threadgroup  the GPU's local memory (LeftoverLocals, CVE-2023-4969), after
//                the other process and while it keeps writing (`_during`)
// Controls:
//   same_heap    a buffer placed where another of the same process was freed:
//                the scan finds the marker where one is left
//   threadgroup_self  the marker read back in the dispatch that wrote it: the
//                memory holds it, but nothing was left behind
//   threadgroup_same_process  written, then scanned by the same process. If
//                this is zero as well, local memory reads as zero to its own
//                writer, and the zeros between processes say nothing more
// A count of zero is what was seen at this size on this run. It does not show
// that the device keeps its users apart.
import Foundation
import Metal

let marker: UInt32 = 0xA5C3_96E1
let args = CommandLine.arguments
func opt(_ n: String, _ d: Int) -> Int { args.firstIndex(of: n).flatMap { $0 + 1 < args.count ? Int(args[$0 + 1]) : nil } ?? d }
let mib = opt("--mib", 256), runs = opt("--runs", 10)
guard (1..<16384).contains(mib), runs > 0 else { print("{\"error\":\"--mib 1 to 16383\"}"); exit(2) } // counts are 32 bits
let bytes = mib << 20
guard let dev = MTLCreateSystemDefaultDevice(), let queue = dev.makeCommandQueue() else {
    print("{\"error\":\"no Metal device\"}"); exit(2)
}
let tgWords = dev.maxThreadgroupMemoryLength / 4
let lib = try! dev.makeLibrary(source: """
#include <metal_stdlib>
using namespace metal;
kernel void fill(device uint *b [[buffer(0)]], constant uint &m [[buffer(1)]], uint i [[thread_position_in_grid]]) { b[i] = m; }
kernel void count(device const uint *b [[buffer(0)]], constant uint &m [[buffer(1)]], device atomic_uint *n [[buffer(2)]],
                  uint i [[thread_position_in_grid]]) {
    if (b[i] == m) atomic_fetch_add_explicit(&n[0], 1, memory_order_relaxed);
    if (b[i] != 0) atomic_fetch_add_explicit(&n[1], 1, memory_order_relaxed);
}
kernel void tg_fill(threadgroup uint *t [[threadgroup(0)]], constant uint &m [[buffer(1)]], constant uint &words [[buffer(3)]],
                    device atomic_uint *n [[buffer(2)]], uint i [[thread_position_in_threadgroup]], uint w [[threads_per_threadgroup]]) {
    for (uint k = i; k < words; k += w) t[k] = m;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    uint c = 0;
    for (uint k = i; k < words; k += w) c += (t[k] == m);
    atomic_fetch_add_explicit(&n[0], c, memory_order_relaxed);
}
kernel void tg_count(threadgroup uint *t [[threadgroup(0)]], constant uint &m [[buffer(1)]], constant uint &words [[buffer(3)]],
                     device atomic_uint *n [[buffer(2)]], uint i [[thread_position_in_threadgroup]], uint w [[threads_per_threadgroup]]) {
    uint c = 0, z = 0;
    for (uint k = i; k < words; k += w) { uint v = t[k]; c += (v == m); z += (v != 0); }
    atomic_fetch_add_explicit(&n[0], c, memory_order_relaxed);
    atomic_fetch_add_explicit(&n[1], z, memory_order_relaxed);
}
""", options: nil)
func pipe(_ n: String) -> MTLComputePipelineState { try! dev.makeComputePipelineState(function: lib.makeFunction(name: n)!) }

/// (marker words, non-zero words) the kernel counted.
func run(_ name: String, _ b: MTLBuffer?, groups: Int = 0) -> (UInt32, UInt32) {
    let p = pipe(name), n = dev.makeBuffer(length: 8, options: .storageModeShared)!
    memset(n.contents(), 0, 8)
    let c = queue.makeCommandBuffer()!, e = c.makeComputeCommandEncoder()!
    var m = marker, w = UInt32(tgWords)
    e.setComputePipelineState(p)
    e.setBytes(&m, length: 4, index: 1); e.setBuffer(n, offset: 0, index: 2); e.setBytes(&w, length: 4, index: 3)
    if let b {
        e.setBuffer(b, offset: 0, index: 0)
        e.dispatchThreads(MTLSize(width: b.length / 4, height: 1, depth: 1), threadsPerThreadgroup: MTLSize(width: p.threadExecutionWidth, height: 1, depth: 1))
    } else {
        e.setThreadgroupMemoryLength(tgWords * 4, index: 0)
        e.dispatchThreadgroups(MTLSize(width: groups, height: 1, depth: 1), threadsPerThreadgroup: MTLSize(width: p.threadExecutionWidth, height: 1, depth: 1))
    }
    e.endEncoding(); c.commit(); c.waitUntilCompleted()
    if let err = c.error { print("{\"error\":\"\(err.localizedDescription)\"}"); exit(3) }
    let r = n.contents().bindMemory(to: UInt32.self, capacity: 2)
    return (r[0], r[1])
}
let groups = 4096
func priv() -> MTLBuffer { dev.makeBuffer(length: bytes, options: .storageModePrivate)! }
func say<N: BinaryInteger>(_ v: (N, N)) { print("\(v.0) \(v.1)") }

if let i = args.firstIndex(of: "--child") {
    switch args[i + 1] {
    case "fill": let b = priv(); _ = run("fill", b); say(run("count", b))
    case "scan": say(run("count", priv()))
    case "tg_fill": say(run("tg_fill", nil, groups: groups))
    case "tg_same": _ = run("tg_fill", nil, groups: groups); say(run("tg_count", nil, groups: groups))
    case "tg_scan": say(run("tg_count", nil, groups: groups))
    case "tg_victim": // writes the marker until its input is closed
        var stop = false
        DispatchQueue.global().async { _ = FileHandle.standardInput.readDataToEndOfFile(); stop = true }
        var n = 0
        while !stop { _ = run("tg_fill", nil, groups: groups); n += 1; if n == 1 { print("writing"); fflush(stdout) } }
        print(n)
    case "tg_listen": // many reads, for what is left between the other's writes
        var t: (UInt64, UInt64) = (0, 0)
        for _ in 0..<200 { let v = run("tg_count", nil, groups: groups); t = (t.0 + UInt64(v.0), t.1 + UInt64(v.1)) }
        say(t)
    default: exit(4)
    }
    exit(0)
}
func child(_ mode: String) -> [Int] {
    let p = Process(), o = Pipe()
    p.executableURL = URL(fileURLWithPath: args[0]); p.arguments = ["--child", mode, "--mib", "\(mib)"]; p.standardOutput = o
    try! p.run(); let d = o.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
    let v = String(decoding: d, as: UTF8.self).split(whereSeparator: { " \n".contains($0) }).compactMap { Int($0) }
    guard p.terminationStatus == 0, v.count == 2 else { print("{\"error\":\"child \(mode) failed\"}"); exit(5) }
    return v
}
// Control: the same place in a heap, without anything clearing it in between.
let hd = MTLHeapDescriptor(); hd.storageMode = .private; hd.type = .placement
hd.size = dev.heapBufferSizeAndAlign(length: 1 << 20, options: .storageModePrivate).size
let heap = dev.makeHeap(descriptor: hd)!
var first: MTLBuffer? = heap.makeBuffer(length: 1 << 20, options: .storageModePrivate, offset: 0)
_ = run("fill", first!); first = nil
let again = run("count", heap.makeBuffer(length: 1 << 20, options: .storageModePrivate, offset: 0)!)

var filled = [Int](), buf = [[Int]](), tgSelf = [Int](), tgSame = [[Int]](), tg = [[Int]]()
for _ in 0..<runs {
    filled.append(child("fill")[0]); buf.append(child("scan"))
    tgSelf.append(child("tg_fill")[0]); tgSame.append(child("tg_same")); tg.append(child("tg_scan"))
}
var during = [[Int]](), writes = [Int]()
for _ in 0..<runs {
    let v = Process(), i = Pipe(), o = Pipe()
    v.executableURL = URL(fileURLWithPath: args[0]); v.arguments = ["--child", "tg_victim"]
    v.standardInput = i; v.standardOutput = o
    try! v.run(); _ = o.fileHandleForReading.availableData // "writing"
    during.append(child("tg_listen"))
    try! i.fileHandleForWriting.close()
    let n = String(decoding: o.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    v.waitUntilExit(); writes.append(Int(n.trimmingCharacters(in: .whitespacesAndNewlines)) ?? -1)
}
let out: [String: Any] = [
    "schema": "broker.accelerator-residue/v1", "device": dev.name, "os": ProcessInfo.processInfo.operatingSystemVersionString,
    "runs": runs, "buffer_words": bytes / 4, "threadgroup_words": tgWords, "threadgroups": groups,
    "control_same_heap": ["words": (1 << 20) / 4, "marker": Int(again.0)],
    "control_fill_seen": filled.min()!, "control_threadgroup_self": tgSelf.min()!,
    "control_threadgroup_same_process": tgSame.map { $0[0] },
    "buffer_marker_words": buf.map { $0[0] }, "buffer_nonzero_words": buf.map { $0[1] },
    "during_marker_words": during.map { $0[0] }, "during_nonzero_words": during.map { $0[1] }, "during_writes": writes, "during_reads": 200,
    "threadgroup_marker_words": tg.map { $0[0] }, "threadgroup_nonzero_words": tg.map { $0[1] },
]
print(String(decoding: try! JSONSerialization.data(withJSONObject: out, options: [.sortedKeys]), as: UTF8.self))
