#!/usr/bin/python

__version__ = {
    'Rev': '$Rev$',
    'Date': '$Date$',
    'Author': '$Author$',
    'URL': '$URL$',
    'Id': '$Id$'
    }

import sys

if not ( '/home/hopper/src/C++/crypto-play' in sys.path ):
    sys.path.append('/home/hopper/src/C++/crypto-play')

import os
import getopt
import cake.db
import traceback
import rfc3548

def setup_cakedb_path():
    if not ( '/home/hopper/src/C++/crypto-play' in cake.db.path ):
        try:
            i = sys.path.index('.')
            cake.db.path[i] = '/home/hopper/src/C++/crypto-play'
        except ValueError, e:
            cake.db.path[0:0] = ['/home/hopper/src/C++/crypto-play']

def parseSendmailArgs(argv):
    opts = None
    out = None
    try:
        out = file("/tmp/logargs.log", 'a')
    except:
        pass
    try:
        opts = getopt.getopt(argv, 'if:')
        if out:
            print >>out, "I understood the arguments."
            for opt in opts[0]:
                if opt[0] == "-i":
                    print >>out, "A dot on a line by itself isn't important."
                elif opt[0] == "-f":
                    print >>out, "The message is from <%s>" % opt[1]
            print >>out, "The message is to <%s>" % '>\n   and <'.join(argv)
    except:
        if out:
            for i in xrange(0, len(argv)):
                print >>out, "%d: '%s'" % (i, argv[i])
    if out:
        print >>out, "==============="
        out.close()
    return opts

class BadCAKEError(Exception):
    def __init__(self, *args):
        Exception.__init__(self, *args)

import caketorfc822
import email
import email.Parser
import email.Utils
import re
import StringIO

_blanklinere = re.compile('^\s*$')

def readHeaders(infile):
    rawhdr = StringIO.StringIO()
    blanklinere = _blanklinere
    line = infile.readline()
    while not blanklinere.match(line):
        rawhdr.write(line)
        line = infile.readline()
    rawhdr.write(line)
    rawhdr = rawhdr.getvalue()
    msghdr = email.Parser.Parser().parsestr(rawhdr, headersonly = True)
    return (msghdr, rawhdr)

_periodre = re.compile('^\.(?:\r)?$')

import popen2

def sendCAKE(opts, sendmail, argv):
    print >>sys.stderr, "opts == %s" % str(opts)
    try:
        period_ends = True
        fromaddrs = []
        toaddrs = map(str.lower, opts[1])
        for opt in opts[0]:
            if opt[0] == "-i":
                period_ends = False
            elif opt[0] == "-f":
                fromaddrs.append(opt[1].lower())
            else:
                raise RuntimeError("Unknown option.")
        if len(fromaddrs) != 1:
            raise RuntimeError("Wrong number of from addresses for CAKE.")
        if fromaddrs[0][-10:] != '@cakem.net':
            raise RuntimeError("Not from a CAKE address.")
    except:
        traceback.print_exc()
        os.execv(sendmail, argv)
    if len(toaddrs) != 1:
        raise BadCAKEError("Wrong number of destination addresses for "\
                           "CAKE.")
    if toaddrs[0][-10:] != '@cakem.net':
        raise BadCAKEError("From a CAKE address, but not to a CAKE "\
                           "address.")
    fromaddrs = fromaddrs[0]
    toaddrs = toaddrs[0]
    fromk = cake.db.privateKey(rfc3548.a2b_base32(fromaddrs[:-10]))
    tok = cake.db.privateKey(rfc3548.a2b_base32(toaddrs[:-10]))
    msghdr, garbage = readHeaders(sys.stdin)
    garbage = None
    if (len(msghdr.get_all('To', [])) > 1) or \
       (len(msghdr.get_all('From', [])) > 1):
        raise BadCAKEError("Message header doesn't match from and to given "\
                           "on command line.")
    msgto = msghdr.get('To', None)
    if msgto is None:
        msghdr['To'] = msgto = email.Utils.formataddr(('', toaddrs))
    elif email.Utils.parseaddr(msgto)[1].lower() != toaddrs:
        raise BadCAKEError("Message header doesn't match from and to given "\
                           "on command line.")
    msgfrom = msghdr.get('From', None)
    if msgfrom is None:
        msghdr['From'] = msgfrom = fromaddrs
    elif email.Utils.parseaddr(msgfrom)[1].lower() != fromaddrs:
        raise BadCAKEError("Message header doesn't match from and to given "\
                           "on command line.")
    date = msghdr.get('Date', None)
    if date is None:
        msghdr['Date'] = date = email.Utils.formatdate(localtime=True)
    rawhdr = StringIO.StringIO(msghdr.as_string())
    garbage, rawhdr = readHeaders(rawhdr)
    rawmsg = StringIO.StringIO()
    if not period_ends:
        rawmsg.write(sys.stdin.read())
    else:
        line = sys.stdin.readline()
        while (len(line) > 0) and (not _periodre.match(line)):
            rawmsg.write(line)
            line = sys.stdin.readline()
    rawmsg = email.Parser.Parser().parsestr(rawmsg.getvalue())
    cakemessage = caketorfc822.sendablemessage("hopper@omnifarious.org",
                                               fromk,
                                               "caketest@omnifarious.org",
                                               tok,
                                               rawmsg)
    print >>sys.stderr, "Running: '%s' -i -f '%s' -- '%s'" % (sendmail, "hopper@omnifarious.org", "caketest@omnifarious.org")
    tosendmail = os.popen("'%s' -i -f '%s' -- '%s'" % (sendmail, "hopper@omnifarious.org", "caketest@omnifarious.org"), 'w')
    tosendmail.write(cakemessage)
    tosendmail.close()
    sys.exit(0)

if __name__ == "__main__":
    setup_cakedb_path()
    print >>sys.stderr, "sys.argv == %s" % str(sys.argv)
    opts = parseSendmailArgs(sys.argv[1:])
    try:
        sendCAKE(opts, "/etc/alternatives/mta", sys.argv)
    except SystemExit, e:
        raise e
    except:
        traceback.print_exc(6)
        sys.exit(2)
