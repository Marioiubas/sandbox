import ctypes, ctypes.util, json, os
out = {}
try:
    metal = ctypes.CDLL("/System/Library/Frameworks/Metal.framework/Metal")
    objc = ctypes.CDLL(ctypes.util.find_library("objc"))
    metal.MTLCreateSystemDefaultDevice.restype = ctypes.c_void_p
    dev = metal.MTLCreateSystemDefaultDevice()
    out["device"] = bool(dev)
    if dev:
        objc.sel_registerName.restype = ctypes.c_void_p
        objc.objc_msgSend.restype = ctypes.c_void_p
        objc.objc_msgSend.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        name = objc.objc_msgSend(dev, objc.sel_registerName(b"name"))
        utf8 = ctypes.CFUNCTYPE(ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p)(("objc_msgSend", objc))
        out["name"] = utf8(name, objc.sel_registerName(b"UTF8String")).decode()
        # allocate a 64 MiB buffer to show the device is usable, not just listed
        objc.objc_msgSend.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
        buf = objc.objc_msgSend(dev, objc.sel_registerName(b"newBufferWithLength:options:"), 64 << 20, 0)
        out["alloc_64mib"] = bool(buf)
except Exception as e:
    out["error"] = repr(e)
print(json.dumps(out))
