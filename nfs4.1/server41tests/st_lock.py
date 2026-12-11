# Tests ported from nfs4.0/servertests/st_lock.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import stateid4
from .environment import check, get_invalid_clientid, makeStaleId, makeBadIDganesha
import time
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()


@ported40
def testFile(t, env):
    """LOCK and LOCKT a regular file

    FLAGS: lock lockt all ported40
    XDEPEND: MKFILE
    CODE: LOCK1
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_file(t.word(), fh, stateid)
    check(res, msg="Locking file %s" % t.word())
    res = c.lock_test(fh)
    check(res, NFS4ERR_DENIED, "Testing file %s is locked" % t.word())

@ported40
def testClose(t, env):
    """LOCK - closing should release locks or return NFS4ERR_LOCKS_HELD

    FLAGS: lock close all ported40
    XDEPEND: MKFILE LOCK1
    CODE: LOCKHELD
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_file(t.word(), fh, stateid)
    check(res, msg="Locking file %s" % t.word())
    res = c.lock_test(fh)
    check(res, NFS4ERR_DENIED, "Testing file %s is locked" % t.word())
    res = c.close_file(t.word(), fh, stateid)
    check(res, [NFS4_OK, NFS4ERR_LOCKS_HELD],
              "Trying to close locked file")
    if res.status == NFS4ERR_LOCKS_HELD:
        t.fail_support("Can not close locked files")
    # Now make sure lock was released
    res = c.lock_test(fh)
    check(res, msg="Testing that close released locks on file %s" % t.word())

@ported40
def testExistingFile(t, env):
    """LOCK a regular file that was opened w/o create

    Note several servers return _ERR_OPENMODE, but this is not a legit
    option. (FRED - why not?)

    FLAGS: lock all ported40
    XDEPEND: MKFILE LOCK1
    CODE: LOCK3
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.close_file(t.word(), fh, stateid)
    check(res)
    fh, stateid = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                 deny=OPEN4_SHARE_DENY_NONE)
    res = c.lock_file(t.word(), fh, stateid)
    check(res, msg="Locking file %s" % t.word())
    res = c.lock_test(fh)
    check(res, NFS4ERR_DENIED, "Testing file %s is locked" % t.word())

@ported40
def test32bitRange(t, env):
    """LOCK ranges over 32 bits should work or return NFS4ERR_BAD_RANGE

    FLAGS: lock locku all ported40
    XDEPEND: MKFILE
    CODE: LOCKRNG
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_file(t.word(), fh, stateid, 0, 0xffffffffffff)
    check(res, [NFS4_OK, NFS4ERR_BAD_RANGE], "LOCK range over 32 bits")
    if res.status == NFS4ERR_BAD_RANGE:
        t.fail_support("Server does not support 64 bit lock ranges")

@ported40
def testOverlap(t, env):
    """LOCK: overlapping locks should work or return NFS4ERR_LOCK_RANGE

    FLAGS: lock all ported40
    XDEPEND: MKFILE LOCK1 LKTOVER
    CODE: LOCKMRG
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid, 25, 75)
    check(res1)
    res2 = c.relock_file(1, fh, res1.lockid, 50, 75)
    check(res2, [NFS4_OK, NFS4ERR_LOCK_RANGE], "Overlapping locks")
    if res2.status == NFS4ERR_LOCK_RANGE:
        t.fail_support("Server does not support lock consolidation")
    # Test the merged lock
    res = c.lock_test(fh)
    check(res, NFS4ERR_DENIED, "Testing file %s is locked" % t.word())
    lock = res.resarray[-1].switch.switch
    if (lock.offset, lock.length) != (25, 100):
        t.fail("Merged lock had [offset,length] = [%i,%i], "
               "expected [25,100]" % (lock.offset, lock.length))

@ported40
def testDowngrade(t, env):
    """LOCK change from write to a read lock

    FLAGS: lock all ported40
    XDEPEND: MKFILE LOCK1
    CODE: LOCKCHGD
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid, 25, 75)
    check(res1)
    # Lock again with read lock
    res2 = c.relock_file(1, fh, res1.lockid, 25, 75, READ_LT)
    check(res2, [NFS4_OK, NFS4ERR_LOCK_NOTSUPP], "Lock downgrade")
    if res2.status == NFS4ERR_LOCK_NOTSUPP:
        t.fail_support("Server does not support atomic lock downgrades")
    # Test the lock has changed
    res = c.lock_test(fh)
    check(res, NFS4ERR_DENIED, "Testing file %s is locked" % t.word())
    if res.resarray[-1].switch.switch.locktype != READ_LT:
        t.fail("Attempted lock downgrade to READ_LT, but got %s" %
               nfs_lock_type4[res.resarray[-1].switch.switch.locktype])

@ported40
def testUpgrade(t, env):
    """LOCK change from read to a write lock

    FLAGS: lock all ported40
    XDEPEND: MKFILE LOCK1
    CODE: LOCKCHGU
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid, 25, 75, READ_LT)
    check(res1)
    # Lock again with write lock
    res2 = c.relock_file(1, fh, res1.lockid, 25, 75, WRITE_LT)
    check(res2, [NFS4_OK, NFS4ERR_LOCK_NOTSUPP], "Lock upgrade")
    if res2.status == NFS4ERR_LOCK_NOTSUPP:
        t.fail_support("Server does not support atomic lock upgrades")
    # Test the lock has changed
    res = c.lock_test(fh)
    check(res, NFS4ERR_DENIED, "Testing file %s is locked" % t.word())
    if res.resarray[-1].switch.switch.locktype != WRITE_LT:
        t.fail("Attempted lock downgrade to WRITE_LT, but got %s" %
               nfs_lock_type4[res.resarray[-1].switch.switch.locktype])

@ported40
def testMode(t, env):
    """LOCK: try to write-lock a read-mode file

    FLAGS: lock all ported40
    XDEPEND: MKFILE
    CODE: LOCK4
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_READ)
    res = c.lock_file(t.word(), fh, stateid)
    check(res, [NFS4_OK, NFS4ERR_OPENMODE],
              "Write-locking a read-mode file")
    if res.status == NFS4_OK:
        t.pass_warn("Allowed write-locking a read-mode file, "
                    "not POSIX-compliant")

@ported40
def testZeroLen(t, env):
    """LOCK with len=0 should return NFS4ERR_INVAL

    FLAGS: lock all ported40
    XDEPEND: MKFILE
    CODE: LOCK5
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_file(t.word(), fh, stateid, 25, 0)
    check(res, NFS4ERR_INVAL, "LOCK with len=0")

@ported40
def testLenTooLong(t, env):
    """LOCK with offset+len overflow should return NFS4ERR_INVAL

    FLAGS: lock all ported40
    XDEPEND: MKFILE
    CODE: LOCK6
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_file(t.word(), fh, stateid, 100, 0xfffffffffffffffe)
    check(res, NFS4ERR_INVAL, "LOCK with offset+len overflow")

@ported40
def testNoFh(t, env):
    """LOCK with no (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: lock emptyfh all ported40
    XDEPEND: MKFILE
    CODE: LOCK7
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_file(t.word(), None, stateid)
    check(res, NFS4ERR_NOFILEHANDLE, "LOCK with no <cfh>")

# LOCK8a, LOCK8b and LOCK8c are not ported.  They test lock and open
# seqids, which an NFSv4.1 server MUST ignore (RFC 8881 sections 8.8
# and 18.10.3).

@ported40
def testOldLockStateid(t, env):
    """LOCK with old lock stateid should return NFS4ERR_OLD_STATEID

    FLAGS: lock oldid all ported40
    XDEPEND: MKFILE
    CODE: LOCK9a
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid, 0, 25)
    check(res1)
    res2 = c.relock_file(1, fh, res1.lockid, 50, 25)
    check(res2)
    res3 = c.relock_file(2, fh, res1.lockid, 100, 25)
    check(res3, NFS4ERR_OLD_STATEID, "LOCK with old lockstateid",
          [NFS4ERR_BAD_STATEID])

@ported40
def testOldOpenStateid(t, env):
    """LOCK with old open stateid should return NFS4ERR_OLD_STATEID

    FLAGS: lock oldid all ported40
    XDEPEND: MKFILE
    CODE: LOCK9b
    """
    c = env.c1
    c.init_connection()
    fh, oldstateid = c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                                      deny=OPEN4_SHARE_DENY_NONE)
    fh, stateid = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res = c.downgrade_file(t.word(), fh, stateid,
                           access=OPEN4_SHARE_ACCESS_READ,
                           deny=OPEN4_SHARE_DENY_NONE)
    check(res)
    stateid = res.resarray[-1].switch.switch.open_stateid
    if oldstateid.seqid == stateid.seqid and oldstateid.other == stateid.other:
        t.fail("Stateid did not change")
    res2 = c.lock_file(t.word(), fh, oldstateid, type=READ_LT)
    # pynfs takes the strictest reading.  RFC 8881 section 8.2.4 only
    # describes a validation procedure that "could be used", and it
    # returns NFS4ERR_OLD_STATEID for a lower seqid.
    check(res2, NFS4ERR_OLD_STATEID, "LOCK with old openstateid")

# FRED - see section 8.1.3
# what is correct return?  what is a lock operation?
@ported40
def testOldOpenStateid2(t, env):
    """LOCK with old open stateid should return NFS4ERR_OLD_STATEID

    FLAGS: lock oldid all ported40
    XDEPEND: MKFILE
    CODE: LOCK9c
    """
    c = env.c1
    c.init_connection()
    fh, oldstateid = c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                                      deny=OPEN4_SHARE_DENY_NONE)
    fh, stateid = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                                 deny=OPEN4_SHARE_DENY_WRITE)
    if oldstateid.seqid == stateid.seqid and oldstateid.other == stateid.other:
        t.fail("Stateid did not change")
    res2 = c.lock_file(t.word(), fh, oldstateid, type=READ_LT)
    check(res2, NFS4ERR_OLD_STATEID, "LOCK with old openstateid",
          [NFS4ERR_BAD_STATEID])

@ported40
def testStaleClientid(t, env):
    """LOCK with a bad clientid in the lock_owner should work

    RFC 8881 section 18.10.3: the server MUST ignore the clientid field of
    locker.open_owner.lock_owner and derive the client ID from the session.

    FLAGS: lock all ported40
    XDEPEND: MKFILE
    CODE: LOCK10
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    orig_clientid = c.clientid
    try:
        c.clientid = get_invalid_clientid()
        res = c.lock_file(t.word(), fh, stateid, 0, 25)
        check(res, msg="LOCK with a bad clientid, which NFSv4.1 ignores")
    finally:
        c.clientid = orig_clientid

#FRED - do open and lock stateids
@ported40
def testBadStateid(t, env):
    """LOCK should return NFS4ERR_BAD_STATEID if use a bad id

    FLAGS: lock badid all ported40
    XDEPEND: MKFILE
    CODE: LOCK11
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.lock_file(t.word(), fh, stateid4(0, b''))
    check(res, NFS4ERR_BAD_STATEID, "LOCK with a bad stateid")

@ported40
def testBadStateidganesha(t, env):
    """LOCK should return NFS4ERR_BAD_STATEID if use a bad id

    FLAGS: ganesha ported40
    XDEPEND: MKFILE
    CODE: LOCK11g
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    # makeBadIDganesha assumes the Ganesha layout of the stateid other
    # field.  The ganesha flag pins this.
    res = c.lock_file(t.word(), fh, makeBadIDganesha(stateid))
    check(res, NFS4ERR_BAD_STATEID, "LOCK with a bad stateid")

@ported40
def testStaleLockStateid(t, env):
    """LOCK with stale lockstateid should return NFS4ERR_BAD_STATEID

    NFSv4.1 has no NFS4ERR_STALE_STATEID for LOCK (RFC 8881 sections
    15.1.16.5 and 15.2).  An unknown "other" field gets
    NFS4ERR_BAD_STATEID (section 8.2.4).

    FLAGS: lock staleid all ported40
    XDEPEND: MKFILE
    CODE: LOCK12a
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res1 = c.lock_file(t.word(), fh, stateid, 0, 25)
    check(res1)
    # makeStaleId assumes the server puts a boot epoch in the first four
    # bytes of the stateid other field.  The staleid flag pins this.
    res2 = c.relock_file(1, fh, makeStaleId(res1.lockid), 50, 25)
    check(res2, NFS4ERR_BAD_STATEID, "LOCK with stale lockstateid")

@ported40
def testStaleOpenStateid(t, env):
    """LOCK with stale openstateid should return NFS4ERR_BAD_STATEID

    NFSv4.1 has no NFS4ERR_STALE_STATEID for LOCK (RFC 8881 sections
    15.1.16.5 and 15.2).  An unknown "other" field gets
    NFS4ERR_BAD_STATEID (section 8.2.4).

    FLAGS: lock staleid all ported40
    XDEPEND: MKFILE
    CODE: LOCK12b
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    # makeStaleId assumes the server puts a boot epoch in the first four
    # bytes of the stateid other field.  The staleid flag pins this.
    res = c.lock_file(t.word(), fh, makeStaleId(stateid))
    check(res, NFS4ERR_BAD_STATEID, "LOCK with stale openstateid")

@ported40
def testTimedoutGrabLock(t, env):
    """LOCK: server should release locks of timed out client

    FLAGS: lock timed all ported40
    XDEPEND: MKFILE
    CODE: LOCK13
    """
    c1 = env.c1
    c1.init_connection()
    # Client 1: create a file and get its fh
    fh1, stateid1 = c1.create_confirm(t.word())
    c2 = env.c2
    c2.init_connection()
    # Client 2: open the file
    fh2, stateid2 = c2.open_confirm(t.word(), deny=OPEN4_SHARE_DENY_NONE)
    # Client 1: lock file
    res1 = c1.lock_file(t.word(), fh1, stateid1)
    check(res1)
    # Now wait, let client1 expire while client2 renews its lease.
    # NFSv4.1 has no RENEW; a COMPOUND of just SEQUENCE renews the
    # lease (RFC 8881 sections 8.3 and 8.8).
    sleeptime = c2.getLeaseTime() // 2
    for i in range(3):
        env.sleep(sleeptime)
        res = c2.compound([])
        check(res)
    # Client 2: Lock file, should work since Client 1's lock has expired
    res2 = c2.lock_file(t.word(), fh2, stateid2, type=READ_LT)
    check(res2, msg="Locking file after another client's lock expires")

@ported40
def testGrabLock1(t, env):
    """MULTIPLE owners trying to get lock

    FLAGS: lock all ported40
    XDEPEND: MKFILE
    CODE: LOCK14
    """
    c = env.c1
    c.init_connection()
    file = c.homedir + [t.word()]
    # owner1 creates a file
    fh1, stateid1 = c.create_confirm(b'owner1', file,
                                     access=OPEN4_SHARE_ACCESS_BOTH,
                                     deny=OPEN4_SHARE_DENY_WRITE)
    # owner2 opens the file
    fh2, stateid2 = c.open_confirm(b'owner2', file,
                                   access=OPEN4_SHARE_ACCESS_READ,
                                   deny=OPEN4_SHARE_DENY_NONE)
    # owner1 locks the file
    res1 = c.lock_file(b'owner1', fh1, stateid1, type=WRITE_LT)
    check(res1)
    # owner2 tries to lock the file, should fail
    res2 = c.lock_file(b'owner2', fh2, stateid2, type=READ_LT)
    check(res2, NFS4ERR_DENIED,
          "Getting read lock when another owner has write lock")
    # owner1 unlocks the file
    res1 = c.unlock_file(1, fh1, res1.lockid)
    check(res1)
    # owner2 tries to lock the file, should work now
    res2 = c.lock_file(b'owner2', fh2, stateid2, type=READ_LT)
    check(res2,
          msg="Getting read lock after another owner has released write lock")

@ported40
def testGrabLock2(t, env):
    """MULTIPLE clients trying to get lock

    FLAGS: lock all ported40
    XDEPEND: MKFILE
    CODE: LOCK15
    """
    c1 = env.c1
    c1.init_connection()
    c2 = env.c2
    c2.init_connection()
    file = c1.homedir + [t.word()]
    # Client1 creates a file
    fh1, stateid1 = c1.create_confirm(b'owner1', file,
                                      access=OPEN4_SHARE_ACCESS_BOTH,
                                      deny=OPEN4_SHARE_DENY_WRITE)
    # Client2 opens the file
    fh2, stateid2 = c2.open_confirm(b'owner2', file,
                                    access=OPEN4_SHARE_ACCESS_READ,
                                    deny=OPEN4_SHARE_DENY_NONE)
    # Client1 locks the file
    res1 = c1.lock_file(b'owner1', fh1, stateid1, type=WRITE_LT)
    check(res1)
    # Client2 tries to lock the file, should fail
    res2 = c2.lock_file(b'owner2', fh2, stateid2, type=READ_LT)
    check(res2, NFS4ERR_DENIED,
          "Getting read lock when another owner has write lock")
    # Client1 unlocks the file
    res1 = c1.unlock_file(1, fh1, res1.lockid)
    check(res1)
    # Client2 tries to lock the file, should work now
    res2 = c2.lock_file(b'owner2', fh2, stateid2, type=READ_LT)
    check(res2,
          msg="Getting read lock after another owner has released write lock")

@ported40
def testReadLocks1(t, env):
    """MULTIPLE owners all trying to get read locks

    FLAGS: lock all ported40
    XDEPEND: MKFILE
    CODE: LOCK16
    """
    c = env.c1
    c.init_connection()
    file = c.homedir + [t.word()]
    # owner1 creates a file
    fh1, stateid1 = c.create_confirm(b'owner1', file,
                                     access=OPEN4_SHARE_ACCESS_BOTH,
                                     deny=OPEN4_SHARE_DENY_NONE)
    # owner2 opens the file
    fh2, stateid2 = c.open_confirm(b'owner2', file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    # owner1 read locks the file
    res1 = c.lock_file(b'owner1', fh1, stateid1, type=READ_LT)
    check(res1)
    # owner2 read locks the file
    res2 = c.lock_file(b'owner2', fh2, stateid2, type=READ_LT)
    check(res2, msg="Getting read lock when another owner has read lock")
    # owner1 write locks the file, should fail
    res1 = c.unlock_file(1, fh1, res1.lockid)
    check(res1)
    res1 = c.relock_file(2, fh1, res1.lockid, type=WRITE_LT)
    check(res1, NFS4ERR_DENIED,
          "Getting write lock when another owner has read lock")

@ported40
def testReadLocks2(t, env):
    """MULTIPLE clients all trying to get read locks

    FLAGS: lock all ported40
    XDEPEND: MKFILE
    CODE: LOCK17
    """
    c1 = env.c1
    c1.init_connection()
    c2 = env.c2
    c2.init_connection()
    file = c1.homedir + [t.word()]
    # Client1 creates a file
    fh1, stateid1 = c1.create_confirm(b'owner1', file,
                                      attrs={FATTR4_MODE: 0o666},
                                      access=OPEN4_SHARE_ACCESS_BOTH,
                                      deny=OPEN4_SHARE_DENY_NONE)
    # Client2 opens the file
    fh2, stateid2 = c2.open_confirm(b'owner2', file,
                                    access=OPEN4_SHARE_ACCESS_BOTH,
                                    deny=OPEN4_SHARE_DENY_NONE)
    # Client1 read locks the file
    res1 = c1.lock_file(b'owner1', fh1, stateid1, type=READ_LT)
    check(res1)
    # Client2 read locks the file
    res2 = c2.lock_file(b'owner2', fh2, stateid2, type=READ_LT)
    check(res2, msg="Getting read lock when another owner has read lock")
    # Client1 write locks the file, should fail
    res1 = c1.unlock_file(1, fh1, res1.lockid)
    check(res1)
    res1 = c1.relock_file(2, fh1, res1.lockid, type=WRITE_LT)
    check(res1, NFS4ERR_DENIED,
          "Getting write lock when another owner has read lock")

##########################################
@ported40
def testFairness(t, env):
    """MULTIPLE blocking locks may or may not be fair

    FLAGS: fairlocks ported40
    XDEPEND: MKFILE
    CODE: LOCK18
    """
    c = env.c1
    c.init_connection()
    # Standard owner opens and locks a file
    fh1, stateid1 = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_NONE)
    res1 = c.lock_file(t.word(), fh1, stateid1, type=WRITE_LT)
    check(res1, msg="Locking file %s" % t.word())
    # Second owner is denied a blocking lock
    file = c.homedir + [t.word()]
    fh2, stateid2 = c.open_confirm(b"owner2", file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res2 = c.lock_file(b"owner2", fh2, stateid2,
                       type=WRITEW_LT, lockowner=b"lockowner2_LOCK18")
    check(res2, NFS4ERR_DENIED, msg="Conflicting lock on %s" % t.word())
    # Standard owner releases lock
    res1 = c.unlock_file(1, fh1, res1.lockid)
    check(res1)
    # Third owner tries to butt in and steal lock second owner is waiting for
    file = c.homedir + [t.word()]
    fh3, stateid3 = c.open_confirm(b"owner3", file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res3 = c.lock_file(b"owner3", fh3, stateid3,
                       type=WRITEW_LT, lockowner=b"lockowner3_LOCK18")
    if res3.status == NFS4_OK:
        t.pass_warn("Locking is not fair")
    check(res3, NFS4ERR_DENIED, msg="Tried to grab lock on %s while another is waiting" % t.word())
    # Second owner goes back and gets his lock
    res2 = c.lock_file(b"owner2", fh2, stateid2,
                       type=WRITEW_LT, lockowner=b"lockowner2_LOCK18")
    check(res2)

@ported40
def testBlockPoll(t, env):
    """Can we handle blocking lock polling

    FLAGS: fairlocks ported40
    XDEPEND: MKFILE
    CODE: LOCK19
    """
    c = env.c1
    c.init_connection()
    # Standard owner opens and locks a file
    fh1, stateid1 = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_NONE)
    res1 = c.lock_file(t.word(), fh1, stateid1, type=WRITE_LT)
    check(res1, msg="Locking file %s" % t.word())
    # Second owner is denied a blocking lock
    file = c.homedir + [t.word()]
    fh2, stateid2 = c.open_confirm(b"owner2", file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res2 = c.lock_file(b"owner2", fh2, stateid2,
                       type=WRITEW_LT, lockowner=b"lockowner2_LOCK19")
    check(res2, NFS4ERR_DENIED, msg="Conflicting lock on %s" % t.word())
    sleeptime = c.getLeaseTime() // 2
    # Poll for lock
    for i in range(4):
        # Note this renews for standard owner
        env.sleep(sleeptime, "Waiting for lock release")
        res2 = c.lock_file(b"owner2", fh2, stateid2,
                           type=WRITEW_LT, lockowner=b"lockowner2_LOCK19")
        check(res2, NFS4ERR_DENIED, msg="Conflicting lock on %s" % t.word())
    # Standard owner releases lock
    res1 = c.unlock_file(1, fh1, res1.lockid)
    check(res1)
    # Third owner tries to butt in and steal lock second owner is waiting for
    file = c.homedir + [t.word()]
    fh3, stateid3 = c.open_confirm(b"owner3", file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res3 = c.lock_file(b"owner3", fh3, stateid3,
                       type=WRITEW_LT, lockowner=b"lockowner3_LOCK19")
    if res3.status == NFS4_OK:
        t.pass_warn("Locking is not fair")
    check(res3, NFS4ERR_DENIED, msg="Tried to grab lock on %s while another is waiting" % t.word())
    # Second owner goes back and gets his lock
    res2 = c.lock_file(b"owner2", fh2, stateid2,
                       type=WRITEW_LT, lockowner=b"lockowner2_LOCK19")
    check(res2)

@ported40
def testBlockTimeout(t, env):
    """Client is denied blocking lock, and then forgets about it

    FLAGS: lock timed all ported40
    XDEPEND: MKFILE
    CODE: LOCK20
    """
    c = env.c1
    c.init_connection()
    # Standard owner opens and locks a file
    fh1, stateid1 = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_NONE)
    res1 = c.lock_file(t.word(), fh1, stateid1, type=WRITE_LT)
    check(res1, msg="Locking file %s" % t.word())
    # Second owner is denied a blocking lock
    file = c.homedir + [t.word()]
    fh2, stateid2 = c.open_confirm(b"owner2", file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res2 = c.lock_file(b"owner2", fh2, stateid2,
                       type=WRITEW_LT, lockowner=b"lockowner2_LOCK20")
    check(res2, NFS4ERR_DENIED, msg="Conflicting lock on %s" % t.word())
    sleeptime = c.getLeaseTime() // 2
    # Wait for queued lock to timeout
    # NFSv4.1 has no RENEW; a COMPOUND of just SEQUENCE renews the
    # lease (RFC 8881 sections 8.3 and 8.8).
    for i in range(3):
        env.sleep(sleeptime, "Waiting for queued blocking lock to timeout")
        res = c.compound([])
        check(res)
    # Standard owner releases lock
    res1 = c.unlock_file(1, fh1, res1.lockid)
    check(res1)
    # Third owner tries to butt in and steal lock second owner is waiting for
    # Should work, since second owner let his turn expire
    file = c.homedir + [t.word()]
    fh3, stateid3 = c.open_confirm(b"owner3", file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res3 = c.lock_file(b"owner3", fh3, stateid3,
                       type=WRITEW_LT, lockowner=b"lockowner3_LOCK20")
    # pynfs takes the strictest reading.  RFC 8881 section 9.6 says the
    # server "may wait" up to lease_time for the waiting client, so a
    # grant right after the unlock is not required.
    check(res3, msg="Grabbing lock after another owner let his 'turn' expire")

@ported40
def testBlockingQueue(t, env):
    """MULTIPLE blocking locks queued up

    FLAGS: fairlocks ported40
    XDEPEND: MKFILE
    CODE: LOCK21
    """
    def geti(owner_name):
        return int(owner_name[5:])
    def reverse(array):
        copy = array[:]
        copy.reverse()
        return copy
    c = env.c1
    c.init_connection()
    num_clients = 5
    file = c.homedir + [t.word()]
    owner = [b"owner%i" % i for i in range(num_clients)]
    # Create the file
    fh = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_NONE)[0]
    # Have each client open the file
    stateid = [None for i in range(num_clients)]
    res = stateid[:]
    for i in range(num_clients):
        stateid[i] = c.open_confirm(owner[i], file,
                                    access=OPEN4_SHARE_ACCESS_BOTH,
                                    deny=OPEN4_SHARE_DENY_NONE)[1]
    seqid = 0
    while owner:
        # Have each client try to lock the file
        for own in owner:
            i = geti(own)
            res[i] = c.lock_file(own, fh, stateid[i], lockseqid=seqid,
                                 type=WRITEW_LT, lockowner=b"lock%s_LOCK21"%own)
            if own == owner[0]:
                check(res[i], msg="Locking file %s" % t.word())
            else:
                check(res[i], NFS4ERR_DENIED,
                      "Conflicting lock on %s" % t.word())
        # Release the lock
        #seqid += 1
        own = owner[0]
        i = geti(own)
        res[i] = c.unlock_file(1, fh, res[i].lockid)
        # Have clients that are not next in line try to get lock
        for own in reverse(owner[2:]):
            i = geti(own)
            res[i] = c.lock_file(own, fh, stateid[i], lockseqid=seqid,
                                 type=WRITEW_LT, lockowner=b"lock%s_LOCK21"%own)
            if res[i].status == NFS4_OK:
                t.pass_warn("Locking is not fair")
            check(res[i], NFS4ERR_DENIED,
                  "Tried to grab lock on %s while another is waiting" % t.word())
        #seqid += 1
        # Remove first owner from the fray
        del owner[0]

@ported40
def testLongPoll(t, env):
    """Check queue not prematurely reaped

    FLAGS: fairlocks ported40
    XDEPEND: MKFILE
    CODE: LOCK22
    """
    c = env.c1
    c.init_connection()
    # Standard owner opens and locks a file
    fh1, stateid1 = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_NONE)
    res1 = c.lock_file(t.word(), fh1, stateid1, type=WRITE_LT)
    check(res1, msg="Locking file %s" % t.word())
    file = c.homedir + [t.word()]
    fh2, stateid2 = c.open_confirm(b"owner2", file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    fh3, stateid3 = c.open_confirm(b"owner3", file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    # Second owner is denied a blocking lock
    res2 = c.lock_file(b"owner2", fh2, stateid2,
                       type=WRITEW_LT, lockowner=b"lockowner2_LOCK22")
    check(res2, NFS4ERR_DENIED, msg="Conflicting lock on %s" % t.word())
    sleeptime = c.getLeaseTime() - 5 # Just in time renewal
    badpoll = 0
    timeleft = 2 * sleeptime
    # Poll for lock
    while timeleft:
        time.sleep(1)
        if badpoll:
            # Third owner tries to butt in and steal lock
            res3 = c.lock_file(b"owner3", fh3, stateid3,
                               type=WRITEW_LT, lockowner=b"lockowner3_LOCK22")
            if res3.status == NFS4_OK:
                t.pass_warn("Locking is not fair")
            check(res3, NFS4ERR_DENIED,
                  "Tried to grab lock on %s while another is waiting" % t.word())
        if timeleft == sleeptime:
            res2 = c.lock_file(b"owner2", fh2, stateid2,
                               type=WRITEW_LT, lockowner=b"lockowner2_LOCK22")
            check(res2, NFS4ERR_DENIED, msg="Conflicting lock on %s" % t.word())
        timeleft -= 1
        badpoll = not badpoll
    # Standard owner releases lock
    res1 = c.unlock_file(1, fh1, res1.lockid)
    check(res1)
    # Third owner tries to butt in and steal lock second owner is waiting for
    res3 = c.lock_file(b"owner3", fh3, stateid3,
                       type=WRITEW_LT, lockowner=b"lockowner3_LOCK22")
    if res3.status == NFS4_OK:
        t.pass_warn("Locking is not fair")
    check(res3, NFS4ERR_DENIED, msg="Tried to grab lock on %s while another is waiting" % t.word())
    # Second owner goes back and gets his lock
    res2 = c.lock_file(b"owner2", fh2, stateid2,
                       type=WRITEW_LT, lockowner=b"lockowner2_LOCK22")
    check(res2)

@ported40
def testOpenDowngradeLock(t, env):
    """OPEN a file RW, then lock R, then downgrade to R, then unlock.

    FLAGS: lock all ported40
    XDEPEND: MKFILE
    CODE: LOCK23
    """
    c = env.c1
    c.init_connection()
    fh, oldstateid = c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                                      deny=OPEN4_SHARE_DENY_NONE)
    fh, stateid = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res = c.lock_file(t.word(), fh, stateid, type=READ_LT)
    check(res, msg="Locking file %s" % t.word())
    lockid = res.lockid
    # The 4.0 test passed the lock stateid to OPEN_DOWNGRADE, checked
    # no result, and never unlocked.  OPEN_DOWNGRADE takes the open
    # stateid (RFC 8881 section 18.18.3), so use it, then unlock as
    # the docstring says.  The lock is READ_LT as the docstring says.
    res = c.downgrade_file(t.word(), fh, stateid,
                           access=OPEN4_SHARE_ACCESS_READ,
                           deny=OPEN4_SHARE_DENY_NONE)
    check(res, msg="OPENDOWNGRADE with a lock held")
    res = c.unlock_file(1, fh, lockid)
    check(res, msg="Unlocking file %s" % t.word())

class open_sequence:
    def __init__(self, client, owner, lockowner):
        self.client = client
        self.owner = owner
        self.lockowner = lockowner
        self.lockseqid = 0
    def open(self, access):
        self.fh, self.stateid = self.client.create_confirm(self.owner,
                                                           access=access,
                                                           deny=OPEN4_SHARE_DENY_NONE,
                                                           mode=UNCHECKED4)
    def downgrade(self, access):
        res = self.client.downgrade_file(self.owner, self.fh, self.stateid,
                                         access=access,
                                         deny=OPEN4_SHARE_DENY_NONE)
        check(res)
        self.stateid = res.stateid
    def close(self):
        # The result is not checked.  A server may return
        # NFS4ERR_LOCKS_HELD for a CLOSE with locks still held
        # (RFC 8881 section 18.2.3), as the 4.0 original allows.
        self.client.close_file(self.owner, self.fh, self.stateid)
    def lock(self, type):
        res = self.client.lock_file(self.owner, self.fh, self.stateid,
                                    type=type, lockowner=self.lockowner,
                                    lockseqid=self.lockseqid)
        check(res)
        self.lockstateid = res.lockid
        self.lockseqid += 1
    def unlock(self):
        res = self.client.unlock_file(1, self.fh, self.lockstateid)
        check(res)
        self.lockstateid = res.lockid
        self.lockseqid += 1

@ported40
def testOpenUpgradeLock(t, env):
    """Try open, lock, open, downgrade, close

    FLAGS: all lock ported40
    CODE: LOCK24
    """
    c= env.c1
    c.init_connection()
    os = open_sequence(c, t.word(), lockowner=b"lockowner_LOCK24")
    os.open(OPEN4_SHARE_ACCESS_READ)
    os.lock(READ_LT)
    os.open(OPEN4_SHARE_ACCESS_WRITE)
    os.unlock()
    os.downgrade(OPEN4_SHARE_ACCESS_WRITE)
    os.lock(WRITE_LT)
    os.close()
