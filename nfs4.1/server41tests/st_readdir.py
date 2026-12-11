# Tests ported from nfs4.0/servertests/st_readdir.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
# The 4.1 nfs4lib calls get_attr_name attr_name.
from nfs4lib import attr_name as get_attr_name
from .environment import check
from .compat40 import ported40

def _compare(t, entries, expect, attrlist=[]):
    names = [e.name for e in entries]
    names.sort()
    expect.sort()
    if names != expect:
        t.fail("Expected READDIR to return %s, instead got %s" %
               (expect, names))
    for e in entries:
        for attr in attrlist:
            if attr not in e.attrdict:
                t.fail("Requested attribute %s not returned for %s" %
                       (get_attr_name(attr), repr(e.name)))
        for attr in e.attrdict:
            if attr not in attrlist:
                t.fail("Unrequested attribute %s returned for %s" %
                       (get_attr_name(attr), repr(e.name)))

def _try_notdir(c, path):
    ops = c.use_obj(path)
    ops += [c.readdir()]
    res = c.compound(ops)
    check(res, NFS4ERR_NOTDIR, "READDIR with non-dir <cfh>")

###################################################

@ported40
def testEmptyDir(t, env):
    """
    FLAGS: readdir dots all ported40
    XDEPEND: MKDIR
    CODE: RDDR1
    """
    c = env.c1
    c.maketree([t.word()])
    entries = c.do_readdir(c.homedir + [t.word()])
    _compare(t, entries, [])

@ported40
def testFirst(t, env):
    """READDIR with cookie=0, maxcount=4096

    FLAGS: readdir all ported40
    XDEPEND: MKDIR MKFILE
    CODE: RDDR2
    """
    c = env.c1
    c.init_connection()
    c.maketree([t.word(), b'file', [b'dir']])
    entries = c.do_readdir(c.homedir + [t.word()], maxcount=4096)
    _compare(t, entries, [b'file', b'dir'])

@ported40
def testAttr(t, env):
    """READDIR with attributes

    FLAGS: readdir all ported40
    XDEPEND: MKDIR MKFILE
    CODE: RDDR3
    """
    c = env.c1
    c.init_connection()
    c.maketree([t.word(), b'file', [b'dir']])
    attrlist = [FATTR4_SIZE, FATTR4_FILEHANDLE]
    entries = c.do_readdir(c.homedir + [t.word()],
                           attr_request=attrlist)
    _compare(t, entries, [b'file', b'dir'], attrlist)

@ported40
def testSubsequent(t, env):
    """READDIR with cookie from previous call

    FLAGS: readdir all ported40
    XDEPEND: MKDIR
    CODE: RDDR4
    """
    c = env.c1
    c.init_connection()
    expected = [b"dir%02i"%i for i in range(100)]
    c.maketree([t.word()] + [[name] for name in expected])
    split = False
    count = 400
    while not split:
        entries = c.do_readdir(c.homedir + [t.word()], maxcount=count)
        count -= 50
        _compare(t, entries, expected)
        # Note: _compare returning guarantees that len(entries)==100
        if entries[0].count != entries[-1].count:
            split = True

@ported40
def testFhFile(t, env):
    """READDIR with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: readdir file all ported40
    XDEPEND: LOOKFILE
    CODE: RDDR5r
    """
    _try_notdir(env.c1, env.opts.usefile)

@ported40
def testFhLink(t, env):
    """READDIR with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: readdir symlink all ported40
    XDEPEND: LOOKLINK
    CODE: RDDR5a
    """
    c = env.c1
    ops = c.use_obj(env.opts.uselink)
    ops += [c.readdir()]
    res = c.compound(ops)
    # The 4.0 original also accepts NFS4ERR_SYMLINK.  RFC 8881 section 15.2
    # does not list it for READDIR, so only NFS4ERR_NOTDIR is accepted here.
    check(res, NFS4ERR_NOTDIR, "READDIR with non-dir <cfh>")

@ported40
def testFhBlock(t, env):
    """READDIR with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: readdir block all ported40
    XDEPEND: LOOKBLK
    CODE: RDDR5b
    """
    _try_notdir(env.c1, env.opts.useblock)

@ported40
def testFhChar(t, env):
    """READDIR with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: readdir char all ported40
    XDEPEND: LOOKCHAR
    CODE: RDDR5c
    """
    _try_notdir(env.c1, env.opts.usechar)

@ported40
def testFhFifo(t, env):
    """READDIR with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: readdir fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: RDDR5f
    """
    _try_notdir(env.c1, env.opts.usefifo)

@ported40
def testFhSocket(t, env):
    """READDIR with non-dir (cfh) should give NFS4ERR_NOTDIR

    FLAGS: readdir socket all ported40
    XDEPEND: LOOKSOCK
    CODE: RDDR5s
    """
    _try_notdir(env.c1, env.opts.usesocket)

@ported40
def testNoFh(t, env):
    """READDIR with no (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: readdir emptyfh all ported40
    CODE: RDDR6
    """
    c = env.c1
    res = c.compound([c.readdir()])
    check(res, NFS4ERR_NOFILEHANDLE, "READDIR with no <cfh>")

# FRED - need bad cookieverf test

@ported40
def testMaxcountZero(t, env):
    """READDIR with maxcount=0 should return NFS4ERR_TOOSMALL

    FLAGS: readdir all ported40
    CODE: RDDR7
    """
    c = env.c1
    ops = c.use_obj(c.homedir) + [c.readdir(maxcount=0)]
    res = c.compound(ops)
    # pynfs takes the strictest reading here.  RFC 8881 section 18.23.3
    # requires NFS4ERR_TOOSMALL only when not even one entry fits.
    check(res, NFS4ERR_TOOSMALL, "READDIR with maxcount=0")

@ported40
def testMaxcountSmall(t, env):
    """READDIR with maxcount=15 should return NFS4ERR_TOOSMALL

    Note the XDR overhead for returning an empty directory is 16 bytes

    FLAGS: readdir all ported40
    XDEPEND: MKDIR
    CODE: RDDR8
    """
    c = env.c1
    c.maketree([t.word()])
    path = c.homedir + [t.word()]
    ops = c.use_obj(path) + [c.readdir(maxcount=15)]
    res = c.compound(ops)
    # pynfs takes the strictest reading here.  RFC 8881 section 18.23.3
    # requires NFS4ERR_TOOSMALL only when not even one entry fits, and an
    # empty directory has no entry.
    check(res, NFS4ERR_TOOSMALL, "READDIR of empty dir with maxcount=15")
    ops = c.use_obj(path) + [c.readdir(maxcount=16)]
    res = c.compound(ops)
    check(res, msg="READDIR of empty dir with maxcount=16")

@ported40
def testDircountVarious(t, env):
    """READDIR with try particular dircount

    FLAGS: readdir all ported40
    XDEPEND: MKDIR
    CODE: RDDR8b
    """
    c = env.c1
    # remember, dircount doesn't include attr data, so we need pretty long
    # names if we're going to hit dircount limit first.
    expected = [b"prettylongdirnamelongenoughhowaboutnowohormaybealittlelonger%02i"%i for i in range(100)]
    c.maketree([t.word()] + [[name] for name in expected])
    path = c.homedir + [t.word()]
    attrlist = [attr.bitnum for attr in env.attr_info if attr.mandatory]
    # The 4.0 original loops over these values but always sends 8172.
    # Send the loop value as the dircount, which is what the range is for.
    for i in range(8000,8300):
        ops = c.use_obj(path) + [c.readdir(dircount=i,maxcount=32768,
                                        attr_request=attrlist)]
        res = c.compound(ops)
        check(res)

@ported40
def testWriteOnlyAttributes(t, env):
    """READDIR with write-only attrs should return NFS4ERR_INVAL

    FLAGS: readdir all ported40
    XDEPEND: MKDIR
    CODE: RDDR9
    """
    c = env.c1
    c.maketree([t.word(), [b'dir']])
    baseops = c.use_obj(c.homedir + [t.word()])
    for attr in [attr for attr in env.attr_info if attr.writeonly]:
        ops = baseops + [c.readdir(attr_request=[attr.bitnum])]
        res = c.compound(ops)
        # pynfs takes the strictest reading here.  RFC 8881 section 18.23.3
        # does not say what a write-only attribute in attr_request gets.
        check(res, NFS4ERR_INVAL, "READDIR with write-only attrs")

@ported40
def testReservedCookies(t, env):
    """READDIR with a reserved cookie should return NFS4ERR_BAD_COOKIE

    FLAGS: readdir all ported40
    CODE: RDDR10
    """
    c = env.c1
    baseops = c.use_obj(c.homedir)
    for cookie in [1,2]:
        ops = baseops + [c.readdir(cookie=cookie)]
        res = c.compound(ops)
        # The cookieverf sent is empty and the cookie is not zero, so the
        # server may return NFS4ERR_NOT_SAME (RFC 8881 section 18.23.3).
        # pynfs takes the strictest reading for BAD_COOKIE.  Section 18.23.3
        # only says cookies one and two SHOULD NOT be used.
        check(res, [NFS4ERR_BAD_COOKIE, NFS4ERR_NOT_SAME],
              "READDIR with reserved cookie=%i" % cookie)

@ported40
def testUnaccessibleDir(t, env):
    """READDIR with (cfh) in unaccessible directory

    FLAGS: readdir all mode000 ported40
    XDEPEND: MKDIR MODE
    CODE: RDDR11
    """
    c = env.c1
    path = c.homedir + [t.word()]
    c.maketree([t.word(), [b'hidden']])
    ops = c.use_obj(path) + [c.setattr({FATTR4_MODE:0})]
    res = c.compound(ops)
    check(res, msg="Setting mode=0 on directory %s" % t.word())
    ops = c.use_obj(path) + [c.readdir()]
    res = c.compound(ops)
    if env.opts.uid == 0:
        check(res, [NFS4_OK, NFS4ERR_ACCESS], "READDIR of directory with mode=0o000")
    else:
        check(res, NFS4ERR_ACCESS, "READDIR of directory with mode=0o000")

@ported40
def testUnaccessibleDirAttrs(t, env):
    """READDIR with (cfh) in unaccessible directory requesting attrs

    FLAGS: readdir all mode000 ported40
    XDEPEND: MKDIR MODE
    CODE: RDDR12
    """
    c = env.c1
    path = c.homedir + [t.word()]
    c.maketree([t.word(), [b'hidden']])
    ops = c.use_obj(path) + [c.setattr({FATTR4_MODE:0})]
    res = c.compound(ops)
    check(res, msg="Setting mode=0 on directory %s" % t.word())
    ops = c.use_obj(path) + \
          [c.readdir(attr_request=[FATTR4_RDATTR_ERROR, FATTR4_TYPE])]
    res = c.compound(ops)
    if env.opts.uid == 0:
        check(res, [NFS4_OK, NFS4ERR_ACCESS], "READDIR of directory with mode=0o000")
    else:
        check(res, NFS4ERR_ACCESS, "READDIR of directory with mode=0o000")
