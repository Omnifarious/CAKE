_version = """$Id$
$URL$"""

## _reversetable = [
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x0e', '\x08', '\x1a', '\x1b', '\x1c', '\x1d', '\x1e', '\x1f',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x00', '\x01', '\x02', '\x03', '\x04', '\x05', '\x06',
##     '\x07', '\x08', '\t', '\n', '\x0b', '\x0c', '\r', '\x0e',
##     '\x0f', '\x10', '\x11', '\x12', '\x13', '\x14', '\x15', '\x16',
##     '\x17', '\x18', '\x19', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x00', '\x01', '\x02', '\x03', '\x04', '\x05', '\x06',
##     '\x07', '\x08', '\t', '\n', '\x0b', '\x0c', '\r', '\x0e',
##     '\x0f', '\x10', '\x11', '\x12', '\x13', '\x14', '\x15', '\x16',
##     '\x17', '\x18', '\x19', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20',
##     '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20', '\x20']
_reversetable = """                                                \x0e\x08\x1a\x1b\x1c\x1d\x1e\x1f         \x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19      \x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19                                                                                                                                     """
_b32enc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

## def l2a_base32(n):
##     e = []
##     chk = n % 37
##     while n > 0:
##         e.append(b32enc[n & 0x1f])
##         n >>= 5
##     e.reverse()
##     e.append(((chk < 32) and b32enc[chk]) or '*#$=U'[chk - 32])
##     return ''.join(e)

def b2a_base32(b):
    easylen = len(b) - (len(b) % 5)
    remainder = 5 - (len(b) % 5)
    lb32enc = _b32enc
    outstr = ''
    for i in xrange(0, len(b), 5):
        if i < easylen:
            section = b[i:i+5]
        else:
            assert remainder != 5
            section = b[i:] + ('\0' * remainder)
        assert len(section) == 5
        out = [None, None, None, None, None, None, None, None]
        section = map(lambda x: ord(x), section)
        out[0] = lb32enc[(section[0] >> 3) & 0x1f]
        out[1] = lb32enc[(section[0] << 2 | section[1] >> 6) & 0x1f]
        out[2] = lb32enc[(section[1] >> 1) & 0x1f]
        out[3] = lb32enc[(section[1] << 4 | section[2] >> 4) & 0x1f]
        out[4] = lb32enc[(section[2] << 1 | section[3] >> 7) & 0x1f]
        out[5] = lb32enc[(section[3] >> 2) & 0x1f]
        out[6] = lb32enc[(section[3] << 3 | section[4] >> 5) & 0x1f]
        out[7] = lb32enc[section[4] & 0x1f]
        outstr += ''.join(out)
    if remainder == 4:
        outstr = outstr[:-6]
    elif remainder == 3:
        outstr = outstr[:-4]
    elif remainder == 2:
        outstr = outstr[:-3]
    elif remainder == 1:
        outstr = outstr[:-1]
    return outstr

def a2b_base32(s):
    table = _reversetable
    s = s.translate(table, ' \t\r\n\f\v=')
    if len(filter(lambda x: ord(x) > 0x1f, s)) > 0:
        raise TypeError("Non-base32 digit found.")
    easylen = len(s) - (len(s) % 8)
    remainder = 8 - (len(s) % 8)
    outstr = ''
    for i in xrange(0, len(s), 8):
        if i < easylen:
            section = s[i:i+8]
        else:
            assert remainder != 8
            section = s[i:] + ('\0' * remainder)
        assert len(section) == 8
        section = map(ord, section)
        out = [None, None, None, None, None]
        out[0] = (section[0] << 3 | section[1] >> 2) & 0xff
        out[1] = (section[1] << 6 | section[2] << 1 | section[3] >> 4) & 0xff
        out[2] = (section[3] << 4 | section[4] >> 1) & 0xff
        out[3] = (section[4] << 7 | section[5] << 2 | section[6] >> 3) & 0xff
        out[4] = (section[6] << 5 | section[7]) & 0xff
        outstr += ''.join(map(chr, out))
    left = ''
    if remainder == 6:
        left = outstr[-4:]
        outstr = outstr[:-4]
    elif remainder == 4:
        left = outstr[-3:]
        outstr = outstr[:-3]
    elif remainder == 3:
        left = outstr[-2:]
        outstr = outstr[:-2]
    elif remainder == 1:
        left = outstr[-1:]
        outstr = outstr[:-1]
    elif remainder != 8:
        raise TypeError("Bad length string for base32 encoding.")
    if len(filter(lambda x: x != '\0', left)) != 0:
        raise TypeError("base32 string didn't properly terminate in trailing 0s.")
    return outstr
