__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

from os import open as _open
from os import read as _read
from os import close as _close
from os import O_RDONLY as _O_RDONLY
from time import time as _time

_bytes_per_sec = 10
_lastreadtime = _time()

def entropyEstimate():
    global _lastreadtime
    global _bytes_per_sec
    curtime = _time()
    estimate = int((curtime - _lastreadtime) * _bytes_per_sec)
    return estimate

def getSeed(size):
    global _lastreadtime
    fd = _open("/dev/urandom", _O_RDONLY)
    try:
        bytes = _read(fd, size)
        _lastreadtime = _time()
    finally:
        try:
            _close(fd)
        except:
            pass
    return bytes
