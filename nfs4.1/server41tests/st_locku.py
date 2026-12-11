# Tests ported from nfs4.0/servertests/st_locku.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import stateid4
from .environment import check, makeStaleId
from .compat40 import ported40


@ported40
def testFile(t, env):
    """LOCKU a regular file

    FLAGS: locku all ported40
    XDEPEND: MKFILE LOCK1
    CODE: LKU1
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid)
    check(res1, msg="Locking file %s" % t.word())
    res2 = c.lock_test(fh)
    check(res2, NFS4ERR_DENIED, "Testing file %s is locked" % t.word())
    res3 = c.unlock_file(1, fh, res1.lockid)
    check(res3, msg="Unlocking locked file %s" % t.word())
    res2 = c.lock_test(fh)
    check(res2, msg="Testing file %s was unlocked" % t.word())

@ported40
def testUnlocked(t, env):
    """LOCKU on an unlocked area should work or return NFS4ERR_LOCK_RANGE

    FLAGS: locku all ported40
    XDEPEND: MKFILE
    CODE: LKUNONE
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid, 100, 100)
    check(res1, msg="Locking file %s" % t.word())
    res2 = c.unlock_file(1, fh, res1.lockid, 0, 50)
    check(res2, [NFS4_OK, NFS4ERR_LOCK_RANGE], "LOCKU on an unlocked area")
    if res2.status == NFS4ERR_LOCK_RANGE:
        t.fail_support("LOCKU on an unlocked area should return OK")

@ported40
def testSplit(t, env):
    """LOCKU inside a locked range should work or return NFS4ERR_LOCK_RANGE

    FLAGS: locku all ported40
    XDEPEND: MKFILE
    CODE: LKUSPLIT
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid, 100, 100)
    check(res1, msg="Locking file %s" % t.word())
    res2 = c.unlock_file(1, fh, res1.lockid, 125, 50)
    check(res2, [NFS4_OK, NFS4ERR_LOCK_RANGE], "LOCKU inside locked area")
    if res2.status == NFS4ERR_LOCK_RANGE:
        t.fail_support("LOCKU inside a locked area should return OK")

@ported40
def testOverlap(t, env):
    """LOCKU on an overlapping range should work or return NFS4ERR_LOCK_RANGE

    FLAGS: locku all ported40
    XDEPEND: MKFILE LKUNONE LKUSPLIT
    CODE: LKUOVER
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid, 100, 100)
    check(res1, msg="Locking file %s" % t.word())
    res2 = c.unlock_file(1, fh, res1.lockid, 50, 100)
    check(res2, [NFS4_OK, NFS4ERR_LOCK_RANGE],
              "LOCKU overlapping a locked area")
    if res2.status == NFS4ERR_LOCK_RANGE:
        # The 4.0 test used t.fail.  RFC 8881 section 18.12.4 says the
        # server "may return" NFS4ERR_LOCK_RANGE, so this is a support gap.
        t.fail_support("LOCKU overlapping a locked area should return OK, "
                       "given server allows other non-matching LOCKUs")

@ported40
def test32bitRange(t, env):
    """LOCKU ranges over 32 bits should work or return NFS4ERR_BAD_RANGE

    FLAGS: lock locku all ported40
    XDEPEND: MKFILE LOCKRNG LKUSPLIT
    CODE: LKU2
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid)
    check(res1)
    res2 = c.unlock_file(1, fh, res1.lockid, 0, 0xffffffffffff)
    check(res2, [NFS4_OK, NFS4ERR_BAD_RANGE, NFS4ERR_LOCK_RANGE],
              "LOCKU range over 32 bits")
    if res2.status == NFS4ERR_BAD_RANGE:
        t.fail("Allowed 64 bit LOCK range, but only 32 bit LOCKU range")
    if res2.status == NFS4ERR_LOCK_RANGE:
        # The 4.0 test used t.fail.  RFC 8881 section 18.12.4 says the
        # server "may return" NFS4ERR_LOCK_RANGE, so this is a support gap.
        t.fail_support("Allowed 32bit splitting of locks, but not 64bit")

@ported40
def testZeroLen(t, env):
    """LOCKU with len=0 should return NFS4ERR_INVAL

    FLAGS: locku all ported40
    XDEPEND: MKFILE
    CODE: LKU3
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid)
    check(res1)
    res2 = c.unlock_file(1, fh, res1.lockid, 1, 0)
    check(res2, NFS4ERR_INVAL, "LOCKU with len=0")

@ported40
def testLenTooLong(t, env):
    """LOCKU with offset+len overflow should return NFS4ERR_INVAL

    FLAGS: locku all ported40
    XDEPEND: MKFILE
    CODE: LKU4
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid)
    check(res1)
    res2 = c.unlock_file(1, fh, res1.lockid, 100, 0xfffffffffffffffe)
    check(res2, NFS4ERR_INVAL, "LOCKU with offset+len overflow")

@ported40
def testNoFh(t, env):
    """LOCKU with no (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: locku emptyfh all ported40
    XDEPEND: MKFILE
    CODE: LKU5
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid)
    check(res1)
    res2 = c.unlock_file(1, None, res1.lockid)
    check(res2, NFS4ERR_NOFILEHANDLE, "LOCKU with no <cfh>")

# LKU6, LKU6b and LKU6c are not ported.  They test the LOCKU seqid,
# which an NFSv4.1 server MUST ignore (RFC 8881 sections 8.8 and
# 18.12.3).

@ported40
def testOldLockStateid(t, env):
    """LOCKU with old lock stateid should return NFS4ERR_OLD_STATEID

    FLAGS: locku oldid all ported40
    XDEPEND: MKFILE
    CODE: LKU7
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid)
    check(res1)
    res2 = c.unlock_file(1, fh, res1.lockid)
    check(res2)
    # Try to unlock again with old stateid
    res3 = c.unlock_file(2, fh, res1.lockid)
    check(res3, NFS4ERR_OLD_STATEID, "LOCKU with old lockstateid",
          [NFS4ERR_BAD_STATEID])

@ported40
def testBadLockStateid(t, env):
    """LOCKU should return NFS4ERR_BAD_STATEID if use a bad id

    FLAGS: locku badid all ported40
    XDEPEND: MKFILE
    CODE: LKU8
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid)
    check(res1)
    res2 = c.unlock_file(1, fh, stateid4(0, b''))
    check(res2, NFS4ERR_BAD_STATEID, "LOCKU with a bad stateid")

@ported40
def testStaleLockStateid(t, env):
    """LOCKU with stale lockstateid should return NFS4ERR_BAD_STATEID

    NFSv4.1 has no NFS4ERR_STALE_STATEID for LOCKU (RFC 8881 sections
    15.1.16.5 and 15.2).  An unknown "other" field gets
    NFS4ERR_BAD_STATEID (section 8.2.4).

    FLAGS: locku staleid all ported40
    XDEPEND: MKFILE
    CODE: LKU9
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid)
    check(res1)
    # makeStaleId assumes the server puts a boot epoch in the first four
    # bytes of the stateid other field.  The staleid flag pins this.
    res2 = c.unlock_file(1, fh, makeStaleId(res1.lockid))
    check(res2, NFS4ERR_BAD_STATEID, "LOCKU with stale lockstateid")

# FRED - what is correct error return?
@ported40
def testTimedoutUnlock(t, env):
    """LOCKU: Try to unlock file after timed out

    A revoked stateid gets NFS4ERR_EXPIRED or NFS4ERR_ADMIN_REVOKED
    (RFC 8881 sections 8.4.3 and 8.2.4).  NFS4_OK is allowed because
    the conflicting open does not force the server to drop a lock.

    FLAGS: locku timed all ported40
    XDEPEND: MKFILE
    CODE: LKU10
    """
    c = env.c1
    c.init_connection()
    sleeptime = c.getLeaseTime() * 3 // 2
    fh, stateid = c.create_confirm(t.word(), attrs={FATTR4_MODE: 0o666})
    res1 = c.lock_file(t.word(), fh, stateid)
    check(res1)
    env.sleep(sleeptime)
    # Conflicting open should force server to drop state
    c2 = env.c2
    c2.init_connection()
    c2.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_WRITE)
    res2 = c.unlock_file(1, fh, res1.lockid)
    # RFC 8881 section 8.4.3: the server may instead invalidate the
    # session and client ID, and SEQUENCE then gets NFS4ERR_BADSESSION.
    # The 4.0 test did not accept NFS4ERR_ADMIN_REVOKED.  Section 8.2.4
    # allows it for revoked state.
    check(res2, [NFS4ERR_EXPIRED, NFS4ERR_ADMIN_REVOKED, NFS4_OK,
                 NFS4ERR_BADSESSION],
              "Try to unlock file after timed out")
