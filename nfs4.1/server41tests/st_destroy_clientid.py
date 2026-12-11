from .st_create_session import create_session
from xdrdef.nfs4_const import *
from .environment import check, fail, create_file, open_file, close_file
import nfs_ops
op = nfs_ops.NFS4ops()
import nfs4lib

def testSupported(t, env):
    """ Do a simple DESTROY_CLIENTID
        destroy an unconfirmed clientid without session

    FLAGS: destroy_clientid all
    CODE: DESCID1
    """
    c = env.c1.new_client(env.testname(t))

    res = env.c1.compound([op.destroy_clientid(c.clientid)])
    check(res)

def testDestroyCIDWS(t, env):
    """ destroy an unconfirmed clientid with session

    FLAGS: destroy_clientid all
    CODE: DESCID2
    """
    c1 = env.c1.new_client(b"%s_1" % env.testname(t))
    c2 = env.c1.new_client(b"%s_2" % env.testname(t))
    sess = c1.create_session()

    res = sess.compound([op.destroy_clientid(c2.clientid)])
    check(res)

def testDestroyBadCIDWS(t, env):
    """ destroy a nonexistant clientid without session

    FLAGS: destroy_clientid all
    CODE: DESCID3
    """
    res = env.c1.compound([op.destroy_clientid(0)])
    check(res, NFS4ERR_STALE_CLIENTID)

def testDestroyBadCIDIS(t, env):
    """ destroy a nonexistant clientid in session

    FLAGS: destroy_clientid all
    CODE: DESCID4
    """
    c = env.c1.new_client(env.testname(t))
    sess = c.create_session()

    res = sess.compound([op.destroy_clientid(0)])
    check(res, NFS4ERR_STALE_CLIENTID)

def testDestroyCIDSessionB(t, env):
    """ destroy clientid using a session belong to that client

    FLAGS: destroy_clientid all
    CODE: DESCID5
    """
    c = env.c1.new_client(env.testname(t))
    sess = c.create_session()

    res = sess.compound([op.destroy_clientid(c.clientid)])
    check(res, NFS4ERR_CLIENTID_BUSY)

def testDestroyCIDCSession(t, env):
    """ destroy a clientid which contains session without session

    FLAGS: destroy_clientid all
    CODE: DESCID6
    """
    c = env.c1.new_client(env.testname(t))
    sess = c.create_session()

    res = env.c1.compound([op.destroy_clientid(c.clientid)])
    check(res, NFS4ERR_CLIENTID_BUSY)

def testDestroyCIDNotOnly(t, env):
    """ destroy a clientid without session with other compound

    FLAGS: destroy_clientid all
    CODE: DESCID7
    """
    res = env.c1.compound([op.destroy_clientid(0), op.reclaim_complete(TRUE)])
    check(res, NFS4ERR_NOT_ONLY_OP)

def testDestroyCIDTwice(t, env):
    """ destroy a clientid twice without session

    FLAGS: destroy_clientid all
    CODE: DESCID8
    """
    c = env.c1.new_client(env.testname(t))

    res = env.c1.compound([op.destroy_clientid(c.clientid)])
    check(res)

    res = env.c1.compound([op.destroy_clientid(c.clientid)])
    check(res, NFS4ERR_STALE_CLIENTID)

def _destroy_session_and_clientid(env, c, sess):
    """Destroy the client's only session, then send DESTROY_CLIENTID alone"""
    res = env.c1.compound([op.destroy_session(sess.sessionid)])
    check(res)
    del env.c1.sessions[sess.sessionid]
    return env.c1.compound([op.destroy_clientid(c.clientid)])

def testDestroyCIDWithOpen(t, env):
    """ destroy a clientid that has no session but holds an open

    RFC 8881 section 18.50.3: "If there are sessions (both idle and
    non-idle), opens, locks, delegations, layouts, and/or wants
    (Section 18.49) associated with the unexpired lease of the client
    ID, the server MUST return NFS4ERR_CLIENTID_BUSY."

    FLAGS: destroy_clientid all
    CODE: DESCID9
    """
    c = env.c1.new_client(env.testname(t))
    sess = c.create_session()
    res = sess.compound([op.reclaim_complete(FALSE)])
    check(res)
    res = create_file(sess, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    res = _destroy_session_and_clientid(env, c, sess)
    check(res, NFS4ERR_CLIENTID_BUSY,
          "DESTROY_CLIENTID of a client ID that holds an open")

    # Cleanup: close the file from a new session
    sess = c.create_session()
    res = close_file(sess, fh, stateid=stateid)
    check(res)

def testDestroyCIDWithDeleg(t, env):
    """ destroy a clientid that has no session but holds a delegation

    The client closes the file first, so it holds only the delegation.

    RFC 8881 section 18.50.3: "If there are sessions (both idle and
    non-idle), opens, locks, delegations, layouts, and/or wants
    (Section 18.49) associated with the unexpired lease of the client
    ID, the server MUST return NFS4ERR_CLIENTID_BUSY."

    FLAGS: destroy_clientid deleg all
    CODE: DESCID10
    """
    c = env.c1.new_client(env.testname(t))
    sess = c.create_session()
    res = sess.compound([op.reclaim_complete(FALSE)])
    check(res)
    access = OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG
    res = create_file(sess, env.testname(t), access=access)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    deleg = res.resarray[-2].delegation
    if deleg.delegation_type != OPEN_DELEGATE_READ:
        res = close_file(sess, fh, stateid=stateid)
        check(res)
        res = open_file(sess, env.testname(t), access=access)
        check(res)
        stateid = res.resarray[-2].stateid
        deleg = res.resarray[-2].delegation
        if deleg.delegation_type != OPEN_DELEGATE_READ:
            fail("Could not get a read delegation")
    delegstateid = deleg.read.stateid
    res = close_file(sess, fh, stateid=stateid)
    check(res)

    res = _destroy_session_and_clientid(env, c, sess)
    check(res, NFS4ERR_CLIENTID_BUSY,
          "DESTROY_CLIENTID of a client ID that holds a delegation")

    # Cleanup: return the delegation from a new session
    sess = c.create_session()
    res = sess.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    check(res)
