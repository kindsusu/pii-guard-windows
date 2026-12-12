"""Windows 클립보드 글 읽기·쓰기 (추가 설치 없이 Windows API 사용)."""

from __future__ import annotations

import ctypes
import sys
import time
from ctypes import wintypes

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002


def _api():
    if sys.platform != "win32":
        raise OSError("클립보드 변환은 Windows에서만 지원한다")
    user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    return user32, kernel32


def _open(user32) -> None:
    for _ in range(20):  # 다른 프로그램이 잠깐 잡고 있을 수 있다
        if user32.OpenClipboard(None):
            return
        time.sleep(0.05)
    raise OSError("클립보드를 열지 못함")


def get_text() -> str:
    user32, kernel32 = _api()
    _open(user32)
    try:
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return ""
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            return ""
        try:
            return ctypes.wstring_at(pointer)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def set_text(text: str) -> None:
    user32, kernel32 = _api()
    data = ctypes.create_unicode_buffer(text)
    size = ctypes.sizeof(data)
    handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, size)
    if not handle:
        raise OSError("클립보드 메모리를 잡지 못함")
    pointer = kernel32.GlobalLock(handle)
    if not pointer:
        kernel32.GlobalFree(handle)
        raise OSError("클립보드 메모리를 잡지 못함")
    ctypes.memmove(pointer, data, size)
    kernel32.GlobalUnlock(handle)
    try:
        _open(user32)
    except OSError:
        kernel32.GlobalFree(handle)
        raise
    try:
        user32.EmptyClipboard()
        if not user32.SetClipboardData(CF_UNICODETEXT, handle):  # 성공하면 메모리는 Windows가 맡는다
            kernel32.GlobalFree(handle)
            raise OSError("클립보드에 쓰지 못함")
    finally:
        user32.CloseClipboard()
