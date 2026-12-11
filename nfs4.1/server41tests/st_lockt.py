# Tests ported from nfs4.0/servertests/st_lockt.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check, get_invalid_clientid
from .compat40 import ported40

@ported40
def testUnlockedFile(t, env):
    """LOCKT on a regular unlocked file

    FLAGS: lockt all ported40
    XDEPEND: MKFILE
    CODE: LKT1
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_test(fh)
    check(res, msg="LOCKT on unlocked file")

@ported40
def testDir(t, env):
    """LOCKT on non-file objects)

    FLAGS: lockt dir all ported40
    XDEPEND: LOOKDIR
    CODE: LKT2d
    """
    c = env.c1
    c.init_connection()
    res = c.lock_test(env.opts.usedir)
    check(res, NFS4ERR_ISDIR, "LOCKT on non-file object")

@ported40
def testFifo(t, env):
    """LOCKT on non-file objects)

    FLAGS: lockt fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: LKT2f
    """
    c = env.c1
    c.init_connection()
    res = c.lock_test(env.opts.usefifo)
    # RFC 8881 section 18.11.3
    check(res, NFS4ERR_WRONG_TYPE, "LOCKT on non-file object")

@ported40
def testLink(t, env):
    """LOCKT on non-file objects)

    FLAGS: lockt symlink all ported40
    XDEPEND: LOOKLINK
    CODE: LKT2a
    """
    c = env.c1
    c.init_connection()
    res = c.lock_test(env.opts.uselink)
    # RFC 8881 section 18.11.3
    check(res, NFS4ERR_SYMLINK, "LOCKT on non-file object")

@ported40
def testBlock(t, env):
    """LOCKT on non-file objects)

    FLAGS: lockt block all ported40
    XDEPEND: LOOKBLK
    CODE: LKT2b
    """
    c = env.c1
    c.init_connection()
    res = c.lock_test(env.opts.useblock)
    # RFC 8881 section 18.11.3
    check(res, NFS4ERR_WRONG_TYPE, "LOCKT on non-file object")

@ported40
def testChar(t, env):
    """LOCKT on non-file objects)

    FLAGS: lockt char all ported40
    XDEPEND: LOOKCHAR
    CODE: LKT2c
    """
    c = env.c1
    c.init_connection()
    res = c.lock_test(env.opts.usechar)
    # RFC 8881 section 18.11.3
    check(res, NFS4ERR_WRONG_TYPE, "LOCKT on non-file object")

@ported40
def testSocket(t, env):
    """LOCKT on non-file objects)

    FLAGS: lockt socket all ported40
    XDEPEND: LOOKSOCK
    CODE: LKT2s
    """
    c = env.c1
    c.init_connection()
    res = c.lock_test(env.opts.usesocket)
    # RFC 8881 section 18.11.3
    check(res, NFS4ERR_WRONG_TYPE, "LOCKT on non-file object")

@ported40
def testPartialLockedFile1(t, env):
    """LOCKT on an unlocked portion of a locked file

    FLAGS: lockt all ported40
    XDEPEND: MKFILE
    CODE: LKT3
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_file(t.word(), fh, stateid, 100, 50)
    check(res, msg="Locking file %s" % t.word())
    res = c.lock_test(fh, 0, 50)
    check(res, msg="LOCKT on an unlocked portion of a locked file")

@ported40
def testPartialLockedFile2(t,env):
    """LOCKT on a locked portion of a locked file

    FLAGS: lockt all ported40
    XDEPEND: MKFILE
    CODE: LKT4
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_file(t.word(), fh, stateid, 100, 50)
    check(res, msg="Locking file %s" % t.word())
    res = c.lock_test(fh, 125, 50)
    check(res, NFS4ERR_DENIED, "LOCKT on a locked portion of a locked file")

@ported40
def test32bitRange(t, env):
    """LOCKT range over 32 bits should work or return NFS4ERR_BAD_RANGE

    FLAGS: lockt all ported40
    XDEPEND: MKFILE LKT1
    CODE: LKT5
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_test(fh, 0, 0xffffffffffff)
    check(res, [NFS4_OK, NFS4ERR_BAD_RANGE], "LOCKT range over 32 bits")
    if res.status == NFS4ERR_BAD_RANGE:
        t.fail_support("Server does not support 64 bit lock ranges")

@ported40
def testOverlap(t, env):
    """LOCKT against your own lock should return NFS4_OK or NFS4ERR_LOCK_RANGE

    FLAGS: lockt all ported40
    XDEPEND: MKFILE
    CODE: LKTOVER
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    lockowner = b"lockowner_LKTOVER"
    res = c.lock_file(t.word(), fh, stateid, 100, 50, lockowner=lockowner)
    check(res, msg="Locking file %s" % t.word())
    res = c.lock_test(fh, 100, 50, tester=lockowner)
    # pynfs takes the strictest reading.  RFC 8881 section 18.11.4 says
    # the LOCKT test SHOULD exclude the current lock-owner's locks.
    check(res, msg="LOCKT against own exactly matching lock")
    res = c.lock_test(fh, 75, 50, tester=lockowner)
    check(res, [NFS4_OK, NFS4ERR_LOCK_RANGE],
              "LOCKT against own overlapping lock")
    if res.status == NFS4ERR_LOCK_RANGE:
        t.fail_support("Server does not support lock consolidation")

@ported40
def testZeroLen(t, env):
    """LOCKT with len=0 should return NFS4ERR_INVAL

    FLAGS: lockt all ported40
    XDEPEND: MKFILE
    CODE: LKT6
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_test(fh, 75, 0)
    check(res, NFS4ERR_INVAL, "LOCKT with len=0")

@ported40
def testLenTooLong(t, env):
    """LOCKT with offset+len overflow should return NFS4ERR_INVAL

    FLAGS: lockt all ported40
    XDEPEND: MKFILE
    CODE: LKT7
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_test(fh, 100, 0xfffffffffffffffe)
    check(res, NFS4ERR_INVAL, "LOCKT with offset+len overflow")

@ported40
def testNoFh(t, env):
    """LOCKT with no (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: lockt emptyfh all ported40
    CODE: LKT8
    """
    c = env.c1
    c.init_connection()
    res = c.lock_test(None)
    check(res, NFS4ERR_NOFILEHANDLE, "LOCKT with no <cfh>")

@ported40
def testStaleClientid(t, env):
    """LOCKT with a bad clientid in the owner should work

    RFC 8881 section 18.11.3: the server MUST ignore the clientid field of
    the owner and derive the client ID from the session.

    FLAGS: lockt all ported40
    XDEPEND: MKFILE
    CODE: LKT9
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    orig_clientid = c.clientid
    try:
        c.clientid = get_invalid_clientid()
        res = c.lock_test(fh)
        check(res, msg="LOCKT with a bad clientid, which NFSv4.1 ignores")
    finally:
        c.clientid = orig_clientid
