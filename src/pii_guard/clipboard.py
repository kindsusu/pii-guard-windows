"""Windows 클립보드 글 읽기·쓰기 (추가 설치 없이 Windows API 사용)."""

from __future__ import annotations

import ctypes
import sys
import time
from collections.abc import Callable
from ctypes import wintypes

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002


def _api():
    if sys.platform != "win32":
        raise OSError("클립보드 변환은 Windows에서만 지원한다")
    user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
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


def _open(user32, owner=None) -> None:
    for _ in range(20):  # 다른 프로그램이 잠깐 잡고 있을 수 있다
        if user32.OpenClipboard(owner):
            return
        time.sleep(0.05)
    raise OSError("클립보드를 열지 못함")


def _read_open(user32, kernel32) -> str:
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


def get_text() -> str:
    user32, kernel32 = _api()
    _open(user32)
    try:
        return _read_open(user32, kernel32)
    finally:
        user32.CloseClipboard()


def snapshot_text() -> tuple[int, str]:
    """텍스트와 Windows 변경 순번을 같은 잠금에서 읽는다."""
    user32, kernel32 = _api()
    _open(user32)
    try:
        text = _read_open(user32, kernel32)
        return user32.GetClipboardSequenceNumber(), text
    finally:
        user32.CloseClipboard()


def _text_handle(kernel32, text: str):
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
    return handle


def _write_open(user32, handle) -> None:
    if not user32.EmptyClipboard() or not user32.SetClipboardData(CF_UNICODETEXT, handle):
        raise OSError("클립보드에 쓰지 못함")


def set_text(text: str) -> None:
    user32, kernel32 = _api()
    handle = _text_handle(kernel32, text)
    try:
        _open(user32)
        try:
            _write_open(user32, handle)
            handle = None  # 성공하면 메모리는 Windows가 맡는다.
        finally:
            user32.CloseClipboard()
    finally:
        if handle:
            kernel32.GlobalFree(handle)


def replace_text(expected: tuple[int, str], text: str, *,
                 owner: int, prepare: Callable[[], None]) -> bool:
    """잠금 하나에서 확인하고 교체한다. 동일한 글을 다시 복사한 변경도 확인한다."""
    user32, kernel32 = _api()
    handle = _text_handle(kernel32, text)
    try:
        _open(user32, owner)
        try:
            current = _read_open(user32, kernel32)
            if (user32.GetClipboardSequenceNumber(), current) != expected:
                return False
            prepare()
            _write_open(user32, handle)
            handle = None
            return True
        finally:
            user32.CloseClipboard()
    finally:
        if handle:
            kernel32.GlobalFree(handle)
