from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import locker4, lock_owner4, open_to_lock_owner4
from .environment import check, fail, create_file, open_file, close_file
import nfs_ops
op = nfs_ops.NFS4ops()

# RFC 8881 section 8.2.4 lists the checks a server makes on a stateid.
# Two of them are tested here:
#
#   "If the client ID in the table entry does not match the client ID
#    associated with the current session, return NFS4ERR_BAD_STATEID."
#
#   "... when a stateid that doesn't represent byte-range locks is
#    passed to the non-from_open case of LOCK or to LOCKU, or when a
#    stateid that does not represent an open is passed to CLOSE or
#    OPEN_DOWNGRADE.  In such cases, the server MUST return
#    NFS4ERR_BAD_STATEID."

def _open(sess, name, access=OPEN4_SHARE_ACCESS_BOTH):
    """Create a file and return its filehandle and open stateid"""
    res = create_file(sess, name, access=access)
    check(res)
    return res.resarray[-1].object, res.resarray[-2].stateid

def _lock(sess, fh, open_stateid, locktype=WRITE_LT, owner=b"lock1"):
    """Take a whole-file lock with a new lock-owner, return the lock stateid"""
    otlo = open_to_lock_owner4(0, open_stateid, 0, lock_owner4(0, owner))
    locker = locker4(open_owner=otlo, new_lock_owner=True)
    res = sess.compound([op.putfh(fh),
                         op.lock(locktype, False, 0, NFS4_UINT64_MAX, locker)])
    check(res, msg="LOCK")
    return res.resarray[-1].lock_stateid

def _unlock(sess, fh, lock_stateid, locktype=WRITE_LT):
    res = sess.compound([op.putfh(fh),
                         op.locku(locktype, 0, lock_stateid,
                                  0, NFS4_UINT64_MAX)])
    check(res, msg="LOCKU")
    return res.resarray[-1].lock_stateid

def testCloseLockStateid(t, env):
    """CLOSE with a lock stateid returns NFS4ERR_BAD_STATEID

    The open stays in place: a CLOSE with the open stateid then succeeds.
    RFC 8881 section 8.2.4: "... when a stateid that does not represent an
    open is passed to CLOSE or OPEN_DOWNGRADE.  In such cases, the server
    MUST return NFS4ERR_BAD_STATEID."

    FLAGS: close stateid all
    CODE: STID1
    """
    sess = env.c1.new_client_session(env.testname(t))
    fh, stateid = _open(sess, env.testname(t))
    lock_stateid = _lock(sess, fh, stateid)
    lock_stateid = _unlock(sess, fh, lock_stateid)

    res = close_file(sess, fh, lock_stateid)
    check(res, NFS4ERR_BAD_STATEID, "CLOSE with a lock stateid")

    res = close_file(sess, fh, stateid)
    check(res, msg="CLOSE with the open stateid after CLOSE with a lock stateid")

def testCloseDelegStateid(t, env):
    """CLOSE with a delegation stateid returns NFS4ERR_BAD_STATEID

    RFC 8881 section 8.2.4: "... when a stateid that does not represent an
    open is passed to CLOSE or OPEN_DOWNGRADE.  In such cases, the server
    MUST return NFS4ERR_BAD_STATEID."

    FLAGS: close stateid deleg all
    CODE: STID2
    """
    sess = env.c1.new_client_session(env.testname(t))
    access = OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG
    res = create_file(sess, env.testname(t), access=access)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    deleg = res.resarray[-2].delegation
    if deleg.delegation_type != OPEN_DELEGATE_READ:
        res = open_file(sess, env.testname(t), access=access)
        check(res)
        stateid = res.resarray[-2].stateid
        deleg = res.resarray[-2].delegation
        if deleg.delegation_type != OPEN_DELEGATE_READ:
            fail("Could not get a read delegation")
    delegstateid = deleg.read.stateid

    res = close_file(sess, fh, delegstateid)
    check(res, NFS4ERR_BAD_STATEID, "CLOSE with a delegation stateid")

    res = close_file(sess, fh, stateid)
    check(res)
    res = sess.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    check(res)

def testOpenDowngradeLockStateid(t, env):
    """OPEN_DOWNGRADE with a lock stateid returns NFS4ERR_BAD_STATEID

    RFC 8881 section 8.2.4: "... when a stateid that does not represent an
    open is passed to CLOSE or OPEN_DOWNGRADE.  In such cases, the server
    MUST return NFS4ERR_BAD_STATEID."

    FLAGS: opendowngrade stateid all
    CODE: STID3
    """
    sess = env.c1.new_client_session(env.testname(t))
    fh, stateid = _open(sess, env.testname(t))
    lock_stateid = _lock(sess, fh, stateid)
    lock_stateid = _unlock(sess, fh, lock_stateid)

    res = sess.compound([op.putfh(fh),
                         op.open_downgrade(lock_stateid, 0,
                                           OPEN4_SHARE_ACCESS_READ,
                                           OPEN4_SHARE_DENY_NONE)])
    check(res, NFS4ERR_BAD_STATEID, "OPEN_DOWNGRADE with a lock stateid")

    res = close_file(sess, fh, stateid)
    check(res)

def testLockuOpenStateid(t, env):
    """LOCKU with an open stateid returns NFS4ERR_BAD_STATEID

    The lock stays held: LOCKT from another lock-owner is denied.
    RFC 8881 section 8.2.4: "... when a stateid that doesn't represent
    byte-range locks is passed to the non-from_open case of LOCK or to
    LOCKU ...  In such cases, the server MUST return
    NFS4ERR_BAD_STATEID."

    FLAGS: locku stateid all
    CODE: STID4
    """
    sess = env.c1.new_client_session(env.testname(t))
    fh, stateid = _open(sess, env.testname(t))
    lock_stateid = _lock(sess, fh, stateid)

    res = sess.compound([op.putfh(fh),
                         op.locku(WRITE_LT, 0, stateid, 0, NFS4_UINT64_MAX)])
    check(res, NFS4ERR_BAD_STATEID, "LOCKU with an open stateid")

    res = sess.compound([op.putfh(fh),
                         op.lockt(WRITE_LT, 0, NFS4_UINT64_MAX,
                                  lock_owner4(0, b"lock2"))])
    check(res, NFS4ERR_DENIED, "LOCKT after LOCKU with an open stateid")

    _unlock(sess, fh, lock_stateid)
    res = close_file(sess, fh, stateid)
    check(res)

def testCloseOtherClient(t, env):
    """CLOSE with another client's open stateid returns NFS4ERR_BAD_STATEID

    The open stays in place: its owner can then close it.
    RFC 8881 section 8.2.4: "If the client ID in the table entry does not
    match the client ID associated with the current session, return
    NFS4ERR_BAD_STATEID."

    FLAGS: close stateid all
    CODE: STID5
    """
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    fh, stateid = _open(sess1, env.testname(t))

    # pynfs takes the strictest reading.  RFC 8881 section 8.2.4 gives a
    # way to validate a stateid ("could be used") and does not say that a
    # stateid of another client MUST get NFS4ERR_BAD_STATEID.
    res = close_file(sess2, fh, stateid)
    check(res, NFS4ERR_BAD_STATEID, "CLOSE with another client's open stateid")

    res = close_file(sess1, fh, stateid)
    check(res, msg="CLOSE by the open's owner")

def testLockuOtherClient(t, env):
    """LOCKU with another client's lock stateid returns NFS4ERR_BAD_STATEID

    The lock stays held: LOCKT from the second client is denied.
    RFC 8881 section 8.2.4: "If the client ID in the table entry does not
    match the client ID associated with the current session, return
    NFS4ERR_BAD_STATEID."

    FLAGS: locku stateid all
    CODE: STID6
    """
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    fh, stateid = _open(sess1, env.testname(t))
    lock_stateid = _lock(sess1, fh, stateid)

    # pynfs takes the strictest reading.  RFC 8881 section 8.2.4 gives a
    # way to validate a stateid ("could be used") and does not say that a
    # stateid of another client MUST get NFS4ERR_BAD_STATEID.
    res = sess2.compound([op.putfh(fh),
                          op.locku(WRITE_LT, 0, lock_stateid,
                                   0, NFS4_UINT64_MAX)])
    check(res, NFS4ERR_BAD_STATEID, "LOCKU with another client's lock stateid")

    res = sess2.compound([op.putfh(fh),
                          op.lockt(WRITE_LT, 0, NFS4_UINT64_MAX,
                                   lock_owner4(0, b"lock2"))])
    check(res, NFS4ERR_DENIED, "LOCKT after another client's LOCKU")

    _unlock(sess1, fh, lock_stateid)
    res = close_file(sess1, fh, stateid)
    check(res)

def testFreeStateidOtherClient(t, env):
    """FREE_STATEID of another client's lock stateid returns NFS4ERR_BAD_STATEID

    RFC 8881 section 8.2.4: "If the client ID in the table entry does not
    match the client ID associated with the current session, return
    NFS4ERR_BAD_STATEID."

    FLAGS: free_stateid stateid all
    CODE: STID7
    """
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    fh, stateid = _open(sess1, env.testname(t))
    lock_stateid = _lock(sess1, fh, stateid)
    lock_stateid = _unlock(sess1, fh, lock_stateid)

    # pynfs takes the strictest reading.  RFC 8881 section 8.2.4 gives a
    # way to validate a stateid ("could be used") and does not say that a
    # stateid of another client MUST get NFS4ERR_BAD_STATEID.
    res = sess2.compound([op.free_stateid(lock_stateid)])
    check(res, NFS4ERR_BAD_STATEID,
          "FREE_STATEID of another client's lock stateid")

    res = sess1.compound([op.free_stateid(lock_stateid)])
    check(res, msg="FREE_STATEID by the lock stateid's owner")
    res = close_file(sess1, fh, stateid)
    check(res)

def testTestStateidOtherClient(t, env):
    """TEST_STATEID of another client's open stateid reports NFS4ERR_BAD_STATEID

    RFC 8881 section 18.48.3: "All stateids are interpreted as being
    associated with the client for the current session."

    FLAGS: test_stateid stateid all
    CODE: STID8
    """
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    fh, stateid = _open(sess1, env.testname(t))

    res = sess2.compound([op.test_stateid([stateid])])
    check(res)
    stat = res.resarray[-1].tsr_status_codes[0]
    # pynfs takes the strictest reading.  Section 18.48.3 ties a stateid
    # to the client of the session, but section 8.2.4 only says a server
    # "could" validate that, so NFS4ERR_BAD_STATEID is not stated.
    if stat != NFS4ERR_BAD_STATEID:
        fail("TEST_STATEID of another client's open stateid returned %s, "
             "expected NFS4ERR_BAD_STATEID" % nfsstat4[stat])

    res = close_file(sess1, fh, stateid)
    check(res)
