from __future__ import generators

__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

import re as _re

_splitter = _re.compile('^(\\([^)]*\\))\s+'
                        '"((?:(?:[^"])|(?:\\\\"))*)"'
                        '\s+"((?:(?:[^"])|(?:\\\\"))*)"$')
_remove_escape = _re.compile('\\\\(.)')

def parseList(boxlist):
    for box in boxlist:
        m = _splitter.match(box)
        groups = list(m.groups())
        groups[2] = _remove_escape.sub('\\1', groups[2])
        yield tuple(groups)

def createCakeBox(imap):
    boxdict = dict()
    for i in parseList(im.list()[1]):
        boxdict[i[2]] = (i[1], i[0])
    inbox = boxdict['INBOX']
    cakeboxname = 'INBOX' + inbox[0] + 'cake'
    incakeboxname = cakeboxname + inbox[0] + 'in'
    outcakeboxname = cakeboxname + inbox[0] + 'out'
    if boxdict.get(cakeboxname) is None:
        imap.create(cakeboxname)
        imap.create(incakeboxname)
        imap.create(outcakeboxname)
    else:
        if boxdict.get(incakeboxname) is None:
            imap.create(incakeboxname)
        if boxdict.get(outcakeboxname) is None:
            imap.create(outcakeboxname)
    imap.subscribe(cakeboxname)
    imap.subscribe(incakeboxname)
    imap.subscribe(outcakeboxname)
    return (cakeboxname, incakeboxname, outcakeboxname)

_findcake = _re.compile('^\s*(\S+)\s+.*\\(\s*BODYSTRUCTURE\s.*\\(\s*"message"\s+"x-cake"\s')

def lookForCake(imap):
    imap.select('INBOX')
    searchresult = imap.search(None, 'OR',
                               'OR', 'SUBJECT', '"cake"',
                               'HEADER', '"Content-Type"', '"multipart"',
                               'HEADER', '"Content-Type"', '"message/x-cake"')
    searchresult = searchresult[1][0].split()
    if len(searchresult) <= 0:
        return searchresult
    msgdata = imap.fetch(','.join(searchresult), '(BODYSTRUCTURE)')
    searchresult = []
    for msg in msgdata[1]:
        match = _findcake.search(msg)
        if match is not None:
            searchresult.append(match.group(1))
    return searchresult

def moveCake(imap):
    parent, inbox, outbox = createCakeBox(imap)
    msgset = lookForCake(imap)
    if len(msgset) > 0:
        msgset = ','.join(msgset)
        res = imap.copy(msgset, parent)
        if res[0] == 'OK':
            return imap.store(msgset, '+FLAGS', '(\\Deleted)')
