"""读取 macOS 内核记录的进程身份，不使用展示用命令行识别可执行文件。"""
import ctypes
import errno
import os
import struct
import subprocess
from dataclasses import dataclass, field


class _BSDInfo(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_uint32) for name in (
            "flags", "status", "xstatus", "pid", "ppid", "uid", "gid", "ruid",
            "rgid", "svuid", "svgid", "reserved")
    ] + [
        ("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32),
        ("files", ctypes.c_uint32), ("pgid", ctypes.c_uint32),
        ("jobc", ctypes.c_uint32), ("device", ctypes.c_uint32),
        ("tpgid", ctypes.c_uint32), ("nice", ctypes.c_int32),
        ("start_seconds", ctypes.c_uint64), ("start_micros", ctypes.c_uint64),
    ]


_proc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
_proc.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                             ctypes.c_void_p, ctypes.c_int]
_proc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
_sysctl = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True).sysctl
_sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                    ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]


class _Timeval(ctypes.Structure):
    _fields_ = [("seconds", ctypes.c_long), ("micros", ctypes.c_int32)]


_sysctlbyname = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True).sysctlbyname
_sysctlbyname.argtypes = [ctypes.c_char_p, ctypes.c_void_p,
                          ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]


def last_system_wake():
    """取内核记录的最近唤醒时间；首次开机尚未睡眠时返回零。"""
    stamp = _Timeval()
    size = ctypes.c_size_t(ctypes.sizeof(stamp))
    if _sysctlbyname(b"kern.waketime", ctypes.byref(stamp), ctypes.byref(size), None, 0) != 0:
        return 0
    return stamp.seconds + stamp.micros / 1_000_000


@dataclass(frozen=True)
class Identity:
    pid: int
    uid: int
    started: int
    path: str
    ppid: int = field(compare=False)


def _kernel_error():
    code = ctypes.get_errno() or errno.EIO
    if code in (errno.ESRCH, errno.ENOENT):
        raise ProcessLookupError(code, os.strerror(code))
    raise OSError(code, os.strerror(code))


def process_identity(pid):
    """启动时刻精确到微秒。进程消失和无读取权限分别抛出异常。"""
    if pid <= 1:
        raise ProcessLookupError(errno.ESRCH, "进程编号无效")
    info = _BSDInfo()
    ctypes.set_errno(0)
    size = _proc.proc_pidinfo(pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info))
    if size != ctypes.sizeof(info):
        _kernel_error()
    if info.pid != pid or info.status == 5:
        raise ProcessLookupError(errno.ESRCH, "原进程已经结束")
    path = ctypes.create_string_buffer(4096)
    ctypes.set_errno(0)
    if _proc.proc_pidpath(pid, path, len(path)) <= 0:
        _kernel_error()
    return Identity(pid, info.uid, info.start_seconds * 1_000_000 + info.start_micros,
                    os.fsdecode(path.value), info.ppid)


def process_argv(pid, limit=6):
    """只解析 argc 范围内需要的参数，保留参数边界，不返回环境或写入日志。"""
    mib = (ctypes.c_int * 3)(1, 49, pid)
    size = ctypes.c_size_t(os.sysconf("SC_ARG_MAX"))
    buffer = ctypes.create_string_buffer(size.value)
    ctypes.set_errno(0)
    if _sysctl(mib, 3, buffer, ctypes.byref(size), None, 0) != 0:
        _kernel_error()
    data = buffer.raw[:size.value]
    if len(data) < 5:
        raise OSError(errno.EIO, "进程启动参数不完整")
    argc = struct.unpack_from("=i", data)[0]
    start = data.find(b"\0", 4)
    if start < 0 or argc <= 0:
        raise OSError(errno.EIO, "无法读取进程启动参数")
    while start < len(data) and data[start] == 0:
        start += 1
    args = []
    for _ in range(min(argc, limit)):
        end = data.find(b"\0", start)
        if end < 0:
            raise OSError(errno.EIO, "进程参数被截断")
        args.append(os.fsdecode(data[start:end]))
        start = end + 1
    return args


def user_processes():
    """进程列表只读取编号、用户及可执行文件，不把文件参数当成应用。"""
    try:
        result = subprocess.run(["/bin/ps", "-axww", "-o", "pid=,uid=,comm="],
                                capture_output=True, timeout=6, check=True)
    except subprocess.SubprocessError as exc:
        raise OSError(errno.EIO, "无法读取进程列表") from exc
    rows = []
    for line in os.fsdecode(result.stdout).splitlines():
        fields = line.split(None, 2)
        if len(fields) == 3 and fields[0].isdigit() and fields[1] == str(os.getuid()):
            rows.append((int(fields[0]), fields[2]))
    if not rows:
        raise OSError(errno.EIO, "进程列表为空，无法核实")
    return rows
