"""What a process can reach of this Mac's accelerators, beyond Metal (ADR-089).

Prints one JSON object. `--host` is the control outside a session: it opens
only what every graphical app opens, never another driver's connection.
No accelerator work is submitted and nothing is read back.
"""
import ctypes
import json
import sys

HOST = "--host" in sys.argv
FW = "/System/Library/Frameworks/%s.framework/%s"
P, U32, I32 = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32

# Driver classes and the kind of connection to ask for. The last field:
# whether the control on the host asks too. The kinds 77 and 1 exist in
# neither driver, so its own refusal ("unsupported") shows it was asked.
DRIVERS = [
    ("IOSurfaceRoot", 0, True),  # memory shared with the GPU
    ("IOSurfaceRoot", 77, True),
    ("IOAccelerator", 0x100005, True),  # the GPU, by its class on any Mac
    ("IOAccelerator", 1, True),
    ("H11ANEIn", 1, False),  # Neural Engine
    ("H1xANELoadBalancer", 1, False),
    ("AppleAVE2Driver", 0, False),  # video encoder
    ("AppleAVD", 1, False),  # video decoder
    ("AppleJPEGDriver", 1, False),
    ("AppleM2ScalerCSCDriver", 0, False),
]
# Services that do such work for a caller, or lead to one that does.
SERVICES = ["com.apple.appleneuralengine", "com.apple.windowserver.active", "com.apple.CARenderServer"]


def load(name):
    return ctypes.CDLL(FW % (name, name))


def drivers():
    io, libc = load("IOKit"), ctypes.CDLL(None)
    io.IOServiceMatching.restype, io.IOServiceMatching.argtypes = P, [ctypes.c_char_p]
    io.IOServiceGetMatchingService.restype, io.IOServiceGetMatchingService.argtypes = U32, [U32, P]
    io.IOServiceOpen.argtypes = [U32, U32, U32, ctypes.POINTER(U32)]
    task = U32.in_dll(libc, "mach_task_self_").value
    out = {}
    for cls, kind, control in DRIVERS:
        svc = io.IOServiceGetMatchingService(0, io.IOServiceMatching(cls.encode()))
        key = "%s:%#x" % (cls, kind)
        if not svc:
            out[key] = "absent"
        elif HOST and not control:
            out[key] = "present"
        else:
            conn = U32()
            rc = io.IOServiceOpen(svc, task, kind, ctypes.byref(conn)) & 0xFFFFFFFF
            out[key] = "opened" if rc == 0 else "0x%08x" % rc
            if rc == 0:
                io.IOServiceClose(conn)
    return out


def services():
    libc = ctypes.CDLL(None)
    boot = U32.in_dll(libc, "bootstrap_port").value
    out = {}
    for name in SERVICES:
        port = U32()
        out[name] = libc.bootstrap_look_up(boot, name.encode(), ctypes.byref(port))
    return out


def opencl():
    cl = load("OpenCL")
    n = U32()
    rc = cl.clGetDeviceIDs(None, ctypes.c_uint64(4), 0, None, ctypes.byref(n))  # CL_DEVICE_TYPE_GPU
    return n.value if rc == 0 else 0


def hardware_encoder():
    """The status of asking for an H.264 encoder that must be hardware."""
    cf, vt = load("CoreFoundation"), load("VideoToolbox")
    cf.CFDictionaryCreate.restype = P
    cf.CFDictionaryCreate.argtypes = [P, ctypes.POINTER(P), ctypes.POINTER(P), ctypes.c_long, P, P]
    key = P.in_dll(vt, "kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder")
    true = P.in_dll(cf, "kCFBooleanTrue")
    spec = cf.CFDictionaryCreate(None, (P * 1)(key.value), (P * 1)(true.value), 1, None, None)
    vt.VTCompressionSessionCreate.restype = I32
    vt.VTCompressionSessionCreate.argtypes = [P, I32, I32, U32, P, P, P, P, P, ctypes.POINTER(P)]
    session = P()
    avc1 = int.from_bytes(b"avc1", "big")
    return vt.VTCompressionSessionCreate(None, 640, 480, avc1, spec, None, None, None, None, ctypes.byref(session))


out = {}
for name, f in [("drivers", drivers), ("services", services), ("opencl_gpus", opencl), ("encoder", hardware_encoder)]:
    try:
        out[name] = f()
    except Exception as e:  # reported, and the test fails on it
        out.setdefault("errors", {})[name] = repr(e)
print(json.dumps(out))
