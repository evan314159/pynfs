from .st_create_session import create_session
from xdrdef.nfs4_const import *
from .environment import check, fail, open_file, create_file, create_confirm, \
    create_close
from xdrdef.nfs4_type import locker4, lock_owner4, open_to_lock_owner4, \
    open_owner4, openflag4, open_claim4
import nfs_ops
op = nfs_ops.NFS4ops()
import nfs4lib

def testSupported(t, env):
    """Do a simple RECLAIM_COMPLETE

    FLAGS: reclaim_complete all
    CODE: RECC1
    """
    c = env.c1.new_client(env.testname(t))
    sess = c.create_session()

    res = sess.compound([op.putrootfh(), op.reclaim_complete(TRUE)])
    check(res)

    res = sess.compound([op.reclaim_complete(FALSE)])
    check(res)

def testReclaimAfterRECC(t, env):
    """If client does subsequent reclaims of locking state after
       RECLAIM_COMPLETE is done, server will return NFS4ERR_NO_GRACE.
       rfc5661 18.51.3

    FLAGS: reclaim_complete all
    CODE: RECC2
    """
    name = env.testname(t)
    c = env.c1.new_client(name)
    sess = c.create_session()

    res = sess.compound([op.reclaim_complete(FALSE)])
    check(res)

    owner = b"owner_%s" % name
    path = sess.c.homedir + [name]
    fh, stateid = create_confirm(sess, owner)

    # Try to reclaims a file which is noexist after RECLAIM_COMPLETE
    res = open_file(sess, owner, path=fh, claim_type=CLAIM_PREVIOUS,
                    access=OPEN4_SHARE_ACCESS_BOTH,
                    deny=OPEN4_SHARE_DENY_NONE,
                    deleg_type=OPEN_DELEGATE_NONE)

    check(res, NFS4ERR_NO_GRACE, warnlist = [NFS4ERR_EXIST | NFS4ERR_RECLAIM_BAD])

    # Cleanup
    res = sess.compound([op.putfh(fh), op.close(0, stateid)])
    check(res)

def testOpenBeforeRECC(t, env):
    """After a client establishes a new client ID, if non-reclaim
       locking operations are done before the RECLAIM_COMPLETE,
       error NFS4ERR_GRACE will be returned. rfc5661 18.51.3

    FLAGS: reclaim_complete all
    CODE: RECC3
    """
    name = env.testname(t)
    c = env.c1.new_client(name)
    sess = c.create_session()

    fname = b"owner_%s" % name
    path = sess.c.homedir + [name]

    res = create_file(sess, fname, path, access=OPEN4_SHARE_ACCESS_BOTH)
    check(res, NFS4ERR_GRACE)

def testDoubleRECC(t, env):
    """If RECLAIM_COMPLETE is done a second time, error
       NFS4ERR_COMPLETE_ALREADY will be returned. rfc5661 18.51.4

    FLAGS: reclaim_complete all
    CODE: RECC4
    """
    name = env.testname(t)
    c = env.c1.new_client(name)
    sess = c.create_session()

    res = sess.compound([op.reclaim_complete(FALSE)])
    check(res)

    # RECLAIM_COMPLETE again
    res = sess.compound([op.reclaim_complete(FALSE)])
    check(res, NFS4ERR_COMPLETE_ALREADY)

def testLockReclaimAfterRECC(t, env):
    """A LOCK reclaim after RECLAIM_COMPLETE returns NFS4ERR_NO_GRACE

    RFC 8881 section 18.51.3: "Once the client sends RECLAIM_COMPLETE,
    the server will not allow the client to do subsequent reclaims of
    locking state for that scope and, if these are attempted, will
    return NFS4ERR_NO_GRACE."

    FLAGS: reclaim_complete all
    CODE: RECC5
    """
    name = env.testname(t)
    c = env.c1.new_client(name)
    sess = c.create_session()

    res = sess.compound([op.reclaim_complete(FALSE)])
    check(res)

    fh, stateid = create_confirm(sess, b"owner_%s" % name)

    otlo = open_to_lock_owner4(0, stateid, 0, lock_owner4(0, b"lock1"))
    locker = locker4(open_owner=otlo, new_lock_owner=True)
    res = sess.compound([op.putfh(fh),
                         op.lock(WRITE_LT, True, 0, NFS4_UINT64_MAX, locker)])
    check(res, NFS4ERR_NO_GRACE, "LOCK reclaim after RECLAIM_COMPLETE")

    # Cleanup
    res = sess.compound([op.putfh(fh), op.close(0, stateid)])
    check(res)

def testOpenClaimFHBeforeRECC(t, env):
    """An OPEN with CLAIM_FH before RECLAIM_COMPLETE returns NFS4ERR_GRACE

    RFC 8881 section 18.51.3: "If non-reclaim locking operations are
    done before the RECLAIM_COMPLETE, an NFS4ERR_GRACE error will be
    returned."

    FLAGS: reclaim_complete all
    CODE: RECC6
    """
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    fh = create_close(sess1, b"owner_%s" % name)

    c2 = env.c1.new_client(b"%s_2" % name)
    sess2 = c2.create_session()
    open_op = op.open(0, OPEN4_SHARE_ACCESS_READ |
                      OPEN4_SHARE_ACCESS_WANT_NO_DELEG,
                      OPEN4_SHARE_DENY_NONE, open_owner4(0, b"owner2"),
                      openflag4(OPEN4_NOCREATE), open_claim4(CLAIM_FH))
    # pynfs takes the strictest reading.  RFC 8881 section 8.4.2.1 says
    # "NFS4ERR_GRACE must always be returned to clients attempting a
    # non-reclaim lock request before doing their own global
    # RECLAIM_COMPLETE", but a server with no grace period is not clearly
    # covered.  RECC3 makes the same assumption.
    res = sess2.compound([op.putfh(fh), open_op])
    check(res, NFS4ERR_GRACE, "OPEN with CLAIM_FH before RECLAIM_COMPLETE")
