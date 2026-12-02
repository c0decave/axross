"""A minimal focus-giving window manager for the real-input tests under
Xvfb (tests/test_review7_real_input.py; after the one of release review
0.15.186, round 7): it maps and raises each new top-level window and gives
it the focus - unless it asks to be shown without activating
(_NET_WM_USER_TIME 0, Qt's WA_ShowWithoutActivating); when one goes, the
focus goes to the window it is transient for, else the one mapped before
it - as KWin, Mutter and xfwm do. No frames, no EWMH beyond that."""
import ctypes, sys, time
X = ctypes.CDLL("libX11.so.6")
X.XOpenDisplay.restype = ctypes.c_void_p
X.XDefaultRootWindow.restype = ctypes.c_ulong
X.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
for f in ("XMapWindow", "XRaiseWindow"):
    getattr(X, f).argtypes = [ctypes.c_void_p, ctypes.c_ulong]
X.XSetInputFocus.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
X.XSelectInput.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_long]
X.XGetTransientForHint.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
class XWindowChanges(ctypes.Structure):
    _fields_ = [("x", ctypes.c_int), ("y", ctypes.c_int), ("width", ctypes.c_int), ("height", ctypes.c_int),
                ("border_width", ctypes.c_int), ("sibling", ctypes.c_ulong), ("stack_mode", ctypes.c_int)]
X.XConfigureWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_uint, ctypes.POINTER(XWindowChanges)]
class XEvent(ctypes.Union):
    _fields_ = [("type", ctypes.c_int), ("pad", ctypes.c_long * 24)]
d = None
for _ in range(50):
    d = X.XOpenDisplay(None)
    if d:
        break
    time.sleep(0.1)
d = ctypes.c_void_p(d)
ERR = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)(lambda _d, _e: 0)
X.XSetErrorHandler(ERR)  # (a window gone meanwhile: ignored)
root = X.XDefaultRootWindow(d)
X.XSelectInput(d, root, (1 << 20) | (1 << 19))  # SubstructureRedirect | SubstructureNotify
X.XSync(d, 0)
X.XInternAtom.restype = ctypes.c_ulong
X.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
X.XGetWindowProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_long, ctypes.c_long,
    ctypes.c_int, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int),
    ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_void_p)]
USER_TIME = X.XInternAtom(d, b"_NET_WM_USER_TIME", 0)
def no_activate(w):
    """_NET_WM_USER_TIME 0: shown without activating (Qt's WA_ShowWithoutActivating)."""
    at, fmt, n, after, data = ctypes.c_ulong(), ctypes.c_int(), ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_void_p()
    if X.XGetWindowProperty(d, w, USER_TIME, 0, 1, 0, 0, ctypes.byref(at), ctypes.byref(fmt), ctypes.byref(n),
                            ctypes.byref(after), ctypes.byref(data)) != 0 or not n.value or not data.value:
        return False
    return ctypes.cast(data, ctypes.POINTER(ctypes.c_ulong))[0] == 0
stack = []  # mapped clients, oldest first
transient = {}
focused = [0]
def focus(w):
    print("focus", hex(w), file=sys.stderr, flush=True)
    X.XSetInputFocus(d, w, 1, 0); focused[0] = w
ev = XEvent()
L = lambda i: ev.pad[i]
while True:
    X.XNextEvent(d, ctypes.byref(ev))
    t = ev.type
    if t == 20:  # MapRequest: parent @32 (pad[4]), window @40 (pad[5])
        w = L(5) & 0xFFFFFFFF
        X.XMapWindow(d, w); X.XRaiseWindow(d, w)
        if w in stack:
            stack.remove(w)
        stack.append(w)
        X.XSync(d, 0)
        par = ctypes.c_ulong(0)
        X.XGetTransientForHint(d, w, ctypes.byref(par)); transient[w] = par.value
        print("map", hex(w), "transient-for", hex(par.value), "no_activate", no_activate(w), file=sys.stderr, flush=True)
        if not no_activate(w):
            focus(w)
    elif t == 23:  # ConfigureRequest
        raw = ctypes.string_at(ctypes.addressof(ev), 96)
        import struct
        w = struct.unpack_from("Q", raw, 40)[0]
        x, y, wd, ht, bw = struct.unpack_from("5i", raw, 48)
        above = struct.unpack_from("Q", raw, 72)[0]; detail = struct.unpack_from("i", raw, 80)[0]
        mask = struct.unpack_from("Q", raw, 88)[0]
        ch = XWindowChanges(x, y, wd, ht, bw, above, detail)
        X.XConfigureWindow(d, w, mask & 0x7F, ctypes.byref(ch))
    elif t in (18, 17):  # UnmapNotify / DestroyNotify: event @32, window @40
        w = L(5) & 0xFFFFFFFF
        print("unmap" if t == 18 else "destroy", hex(w), w in stack, file=sys.stderr, flush=True)
        if w in stack:
            stack.remove(w)
            if focused[0] == w or True:
                parent = transient.get(w, 0)
                target = parent if parent in stack else (stack[-1] if stack else 0)
                if target:
                    focus(target)
    X.XFlush(d)
