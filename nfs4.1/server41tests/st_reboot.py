from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from .environment import check, fail, create_file, open_file, create_confirm, close_file
import sys
import os
import time
import logging
import nfs_ops
op = nfs_ops.NFS4ops()
from rpc.rpc import RPCTimeout
from .compat40 import ported40

# NOTE - reboot tests are NOT part of the standard test suite

log = logging.getLogger("test.env")

def _getleasetime(sess):
    res = sess.compound([op.putrootfh(), op.getattr(1 << FATTR4_LEASE_TIME)])
    return res.resarray[-1].obj_attributes[FATTR4_LEASE_TIME]

def _waitForReboot(env):
    env.serverhelper(b"reboot")
    # Wait until the server is back up.
    # The following blocks until it gets a response,
    # which happens when the server comes back up.
    env.c1.c1 = env.c1.connect(env.c1.server_address)
    # Go ahead and whack the cached session and client ids now
    # to avoid errors in Environment.finish().
    env.c1.sessions = {}
    env.c1.clients = {}
    return int(time.time())

def create_session(c, cred=None, flags=0):
    """Send a simple CREATE_SESSION"""
    chan_attrs = channel_attrs4(0,8192,8192,8192,128,8,[])
    sec = [callback_sec_parms4(0)]
    res = c.c.compound([op.create_session(c.clientid, c.seqid, flags,
                                        chan_attrs, chan_attrs,
                                        123, sec)], cred)
    return res

def reclaim_complete(sess, dup=False):
    rc_op = op.reclaim_complete(FALSE)
    res = sess.compound([rc_op])
    if not dup:
        check(res, msg="reclaim_complete")
    else:
        check(res, NFS4ERR_COMPLETE_ALREADY, msg="Duplicate reclaim_complete")

#####################################################

def testRebootValid(t, env):
    """REBOOT with valid CLAIM_PREVIOUS

    FLAGS: reboot
    DEPEND:
    CODE: REBT1
    """
    name = env.testname(t)
    owner = b"owner_%s" % name
    c = env.c1.new_client(env.testname(t))
    sess = c.create_session()
    reclaim_complete(sess)
    fh, stateid = create_confirm(sess, owner)
    sleeptime = 5 + _getleasetime(sess)
    _waitForReboot(env)
    try:
        res = create_session(c)
        check(res, NFS4ERR_STALE_CLIENTID, "Reclaim using old clientid")
        c = env.c1.new_client(env.testname(t))
        sess = c.create_session()
        newleasetime = _getleasetime(sess)
        sleeptime = max(sleeptime, 5 + newleasetime)
        res = open_file(sess, owner, path=fh, claim_type=CLAIM_PREVIOUS,
                       access=OPEN4_SHARE_ACCESS_BOTH,
                       deny=OPEN4_SHARE_DENY_NONE,
                       deleg_type=OPEN_DELEGATE_NONE)
        check(res, msg="Reclaim using newly created clientid")
        reclaim_complete(sess)
    finally:
        env.sleep(sleeptime, "Waiting for grace period to end")

class State(object):
    def __init__(self, name, owner, c, sess, fh):
        self.name = name
        self.owner = owner
        self.c = c
        self.sess = sess
        self.fh = fh

def doTestOneClientGrace(t, env, state, dup=False):
    if not dup:
        res = state.sess.compound([])
        check(res, NFS4ERR_BADSESSION, "Bare sequence after reboot")
        res = create_session(state.c)
        check(res, NFS4ERR_STALE_CLIENTID, "Reclaim using old clientid")
    c = env.c1.new_client(state.name)
    state.c = c
    sess = c.create_session()
    state.sess = sess
    lease_time = _getleasetime(sess)
    res = open_file(sess, state.owner, path=state.fh,
                   claim_type=CLAIM_PREVIOUS,
                   access=OPEN4_SHARE_ACCESS_BOTH,
                   deny=OPEN4_SHARE_DENY_NONE,
                   deleg_type=OPEN_DELEGATE_NONE)
    if not dup:
        check(res, msg="Reclaim using newly created clientid")
        fh = res.resarray[-1].object
        stateid = res.resarray[-2].stateid
    else:
        check(res, NFS4ERR_NO_GRACE, msg="Duplicate reclaim")
    reclaim_complete(sess, dup)
    if not dup:
        close_file(sess, fh, stateid=stateid)
    res = open_file(sess, state.owner, claim_type=CLAIM_NULL,
                   access=OPEN4_SHARE_ACCESS_BOTH,
                   deny=OPEN4_SHARE_DENY_NONE,
                   deleg_type=OPEN_DELEGATE_NONE)
    check(res, NFS4ERR_GRACE, "New open during grace")
    return lease_time

def doTestOneClientNoGrace(t, env, state):
    res = open_file(state.sess, state.owner, claim_type=CLAIM_NULL,
                   access=OPEN4_SHARE_ACCESS_BOTH,
                   deny=OPEN4_SHARE_DENY_NONE,
                   deleg_type=OPEN_DELEGATE_NONE)
    if (res.status == NFS4ERR_GRACE):
        return res
    check(res, msg="New open after all clients done reclaiming")
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    close_file(state.sess, fh, stateid=stateid)
    return res

# The server may have lifted the grace period early, but it's not obligated.
# Keep looping until all the clients have done a normal open.  If the server
# didn't lift the grace period early we don't want to fail the test, but we
# do want to log a message.
def doTestAllClientsNoGrace(t, env, states):
        all_done = False
        warn_grace = False
        start_time = int(time.time())
        ok_time = 0
        while not all_done:
            all_done = True
            for state in states:
                res = doTestOneClientNoGrace(t, env, state)
                if res.status == NFS4ERR_GRACE:
                    warn_grace = True
                    all_done = False
                elif not ok_time:
                    ok_time = int(time.time())
            if not all_done:
                time.sleep(1)
        if warn_grace:
            lift_time = ok_time - start_time
            log.warn("server took approximately %d seconds to lift grace "
                        "after all clients reclaimed" % lift_time)

def doTestRebootWithNClients(t, env, n=10, double_reboot=False,
                             double_reclaim=False):
    if double_reboot and double_reclaim:
        raise RuntimeError("double_reboot and double_reclaim cannot both be true")

    boot_time = int(time.time())
    lease_time = 90
    states = []
    block = env.c1.new_client_session(b"%s_block" % env.testname(t))
    for i in range(n):
        name = b"%s_client_%i" % (env.testname(t), i)
        owner = b"owner_%s" % name
        c = env.c1.new_client(name)
        sess = c.create_session()
        reclaim_complete(sess)
        fh, stateid = create_confirm(sess, owner)
        states.append(State(name, owner, c, sess, fh))
    lease_time = _getleasetime(sess)
    boot_time = _waitForReboot(env)

    try:
        if double_reboot or double_reclaim:
            for i in range(n//2):
                lease_time = doTestOneClientGrace(t, env, states[i])

        if double_reboot:
           boot_time = _waitForReboot(env)

        if double_reclaim:
            for i in range(n//2):
                lease_time = doTestOneClientGrace(t, env, states[i], True)
            for i in range(n//2, n):
                lease_time = doTestOneClientGrace(t, env, states[i])
        else:
            for i in range(n):
                lease_time = doTestOneClientGrace(t, env, states[i])

        # At this point, all clients should have recovered except for 'block'.
        # Recover that one now.
        block = env.c1.new_client_session(b"%s_block" % env.testname(t))

        # The server may have lifted the grace period early.  Test it.
        doTestAllClientsNoGrace(t, env, states)
    finally:
        env.sleep(lease_time + 5, "Waiting for grace period to end")

def testRebootWithManyClients(t, env):
    """Reboot with many clients

    FLAGS: reboot
    CODE: REBT2a
    """
    return doTestRebootWithNClients(t, env)

def testRebootWithManyManyClients(t, env):
    """Reboot with many many clients

    FLAGS: reboot
    CODE: REBT2b
    """
    return doTestRebootWithNClients(t, env, 100)

def testRebootWithManyManyManyClients(t, env):
    """Reboot with many many many clients

    FLAGS: reboot
    CODE: REBT2c
    """
    return doTestRebootWithNClients(t, env, 1000)

def testDoubleRebootWithManyClients(t, env):
    """Double reboot with many clients

    FLAGS: reboot
    CODE: REBT3a
    """
    return doTestRebootWithNClients(t, env, double_reboot=True)

def testDoubleRebootWithManyManyClients(t, env):
    """Double reboot with many many clients

    FLAGS: reboot
    CODE: REBT3b
    """
    return doTestRebootWithNClients(t, env, 100, True)

def testDoubleRebootWithManyManyManyClients(t, env):
    """Double reboot with many many many clients

    FLAGS: reboot
    CODE: REBT3c
    """
    return doTestRebootWithNClients(t, env, 1000, True)

def testRebootWithManyClientsDoubleReclaim(t, env):
    """Reboot with many clients where half try to reclaim twice

    FLAGS: reboot
    CODE: REBT4a
    """
    return doTestRebootWithNClients(t, env, double_reclaim=True)

def testRebootWithManyManyClientsDoubleReclaim(t, env):
    """Reboot with many many clients where half try to reclaim twice

    FLAGS: reboot
    CODE: REBT4b
    """
    return doTestRebootWithNClients(t, env, 100, double_reclaim=True)

def testRebootWithManyManyManyClientsDoubleReclaim(t, env):
    """Reboot with many many many clients where half try to reclaim twice

    FLAGS: reboot
    CODE: REBT4c
    """
    return doTestRebootWithNClients(t, env, 1000, double_reclaim=True)

def testRebootWithLateReclaim(t, env):
    """Reboot with client that starts reclaim near end of grace

    FLAGS: reboot
    CODE: REBT5
    """
    boot_time = int(time.time())
    lease_time = 90
    fh = []
    stateid = []
    name = b"%s_client" % env.testname(t)
    owner = b"owner_%s" % name
    c = env.c1.new_client(name)
    sess = c.create_session()
    reclaim_complete(sess)
    N = 42
    for i in range(N):
        path = sess.c.homedir + [b"%s_file_%i" % (owner, i)]
        tmpfh, tmpstateid = create_confirm(sess, owner, path)
        fh.append(tmpfh)
    lease_time = _getleasetime(sess)
    boot_time = _waitForReboot(env)
    try:
        sleep_time = lease_time - 5
        env.sleep(sleep_time, "Delaying start of reclaim")
        res = sess.compound([])
        check(res, NFS4ERR_BADSESSION, "Bare sequence after reboot")
        res = create_session(c)
        check(res, NFS4ERR_STALE_CLIENTID, "Reclaim using old clientid")
        c = env.c1.new_client(name)
        sess = c.create_session()
        lease_time = _getleasetime(sess)
        # Reclaim open files, with a short delay between each open reclaim.
        # This should put us at the end of the original grace period.  The
        # server might keep extending the grace period by 1 second (up to
        # an additional lease period in total) as long as we keep reclaming.
        for i in range(N):
            res = open_file(sess, owner, path=fh[i], claim_type=CLAIM_PREVIOUS,
                           access=OPEN4_SHARE_ACCESS_BOTH,
                           deny=OPEN4_SHARE_DENY_NONE,
                           deleg_type=OPEN_DELEGATE_NONE)
            check(res, msg="Reclaim using newly created clientid")
            tmpstateid = res.resarray[-2].stateid
            stateid.append(tmpstateid)
            time.sleep(0.25)
        reclaim_complete(sess)
        for i in range(N):
            close_file(sess, fh[i], stateid[i])
    finally:
        env.sleep(lease_time + 5, "Waiting for grace period to end")

# Tests ported from nfs4.0/servertests/st_reboot.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
#
# Changes for NFSv4.1 (RFC 8881):
# - A restarted server has no sessions, so a request on a session from
#   before the restart gets NFS4ERR_BADSESSION from SEQUENCE, where 4.0
#   got NFS4ERR_STALE_CLIENTID (section 8.4.2).  The 4.0 RENEW checks
#   become a bare SEQUENCE, because RENEW MUST NOT be implemented
#   (section 8.8).  A server may also return NFS4ERR_DEADSESSION for such
#   a session (section 8.4.2), so the tests accept both errors.
# - compat40's init_connection() sends RECLAIM_COMPLETE, after which the
#   server returns NFS4ERR_NO_GRACE to reclaims (section 18.51.3).  A
#   client that reclaims after the restart uses _reclaim_connection()
#   instead, with the client owner it had before the restart.
# - _waitForReboot40() reconnects after the restart, as _waitForReboot()
#   does, and reads the new lease time over a new session.

def _waitForReboot40(c, env):
    """Wait for server to reboot.

    Returns an estimate of how long grace period will last.
    """
    oldleasetime = c.getLeaseTime()
    env.serverhelper(b"reboot")
    # Wait until the server is back up.  connect() blocks until the
    # server answers.  Drop the cached sessions and client IDs, which the
    # restart destroyed.
    nc = c.c # the NFSv4.1 client under compat40
    nc.c1 = nc.connect(nc.server_address)
    nc.sessions = {}
    nc.clients = {}
    sess = nc.new_client_session(c.id + b"_lease")
    newleasetime = _getleasetime(sess)
    return 5 + max(oldleasetime, newleasetime)

def _reclaim_connection(c, id=None):
    """compat40's init_connection() without RECLAIM_COMPLETE, so the client
    can reclaim (RFC 8881 section 18.51.3)"""
    if id is None:
        id = c.id
    client = c.c.new_client(id, verf=c.verifier, cred=c.cred)
    c.sess = client.create_session()
    c.clientid = client.clientid
    return c.clientid, None

def _get_deleg(t, c, path, funct=None, response=NFS4_OK, write=False,
               deny=OPEN4_SHARE_DENY_NONE):
    """_get_deleg() from nfs4.0/servertests/st_delegation.py, without the
    4.0 callback server: NFSv4.1 delegations use the session back channel"""
    time.sleep(0.5) # Give server time to check callback path
    # Unlike the 4.0 original, ask for delegations.  compat40 adds
    # OPEN4_SHARE_ACCESS_WANT_NO_DELEG to every OPEN unless want_deleg is
    # set (RFC 8881 section 18.16.3).  The flag stays off for the later
    # CLAIM_PREVIOUS reclaim OPEN on the same client.
    c.want_deleg = True
    if write:
        access = OPEN4_SHARE_ACCESS_WRITE
        deleg = OPEN_DELEGATE_WRITE
        name = "write delegation"
    else:
        access = OPEN4_SHARE_ACCESS_READ
        deleg = OPEN_DELEGATE_READ
        name = "read delegation"
    # Create the file
    res = c.create_file(t.word(), path, access=access, deny=deny,
                        attrs={FATTR4_MODE: 0o666})
    check(res)
    fh, stateid = c.confirm(t.word(), res)
    # Check for delegation
    deleg_info = res.resarray[-2].switch.switch.delegation
    if deleg_info.delegation_type == deleg:
        return deleg_info, fh, stateid

    # Try opening the file again
    res = c.open_file(t.word(), path, access=access, deny=deny)
    check(res)
    fh, stateid = c.confirm(t.word(), res)
    deleg_info = res.resarray[-2].switch.switch.delegation
    if deleg_info.delegation_type != deleg:
        t.pass_warn("Could not get %s" % name)
    return deleg_info, fh, stateid

@ported40
def testManyClaims(t, env):
    """REBOOT test

    FLAGS: reboot ported40
    XDEPEND: MKDIR MKFILE
    CODE: REBT2
    """
    c = env.c1
    clientcount = 5
    pid = str(os.getpid()).encode()
    basedir = c.homedir + [t.word()]
    res = c.create_obj(basedir)
    check(res, msg="Creating test directory %s" % t.word())
    # Make lots of client ids
    fhdict = {}
    idlist = [b'pynfs%s%06i' % (pid, x) for x in range(clientcount)]
    badids = [b'badpynfs%s%06i' % (pid, x) for x in range(clientcount)]
    for id in idlist:
        c.init_connection(id)
        fh, stateid = c.create_confirm(t.word(), basedir + [id])
        fhdict[id] = fh
    sleeptime = _waitForReboot40(c, env)
    try:
        # Lots of reclaims
        badfh = fhdict[idlist[-1]]
        for goodid, badid in zip(idlist, badids):
            _reclaim_connection(c, goodid)
            res = c.open_file(t.word(), fhdict[goodid],
                              claim_type=CLAIM_PREVIOUS,
                              deleg_type=OPEN_DELEGATE_NONE)
            check(res, msg="Reclaim with valid clientid %s" % goodid)
            _reclaim_connection(c, badid)
            res = c.open_file(t.word(), badfh, claim_type=CLAIM_PREVIOUS,
                              deleg_type=OPEN_DELEGATE_NONE)
            check(res, [NFS4ERR_NO_GRACE, NFS4ERR_RECLAIM_BAD],
                      "Reclaim with bad clientid %s" % badid)
    finally:
        env.sleep(sleeptime, "Waiting for grace period to end")

@ported40
def testRebootWait(t, env):
    """REBOOT with late CLAIM_PREVIOUS should return NFS4ERR_NO_GRACE

    FLAGS: reboot ported40
    XDEPEND: MKFILE
    CODE: REBT3
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    sleeptime = _waitForReboot40(c, env)
    try:
        env.sleep(sleeptime/2, "Waiting till halfway through grace period")
        res = c.open_file(t.word(), fh, claim_type=CLAIM_PREVIOUS,
                       deleg_type=OPEN_DELEGATE_NONE)
        check(res, [NFS4ERR_BADSESSION, NFS4ERR_DEADSESSION],
              "Reclaim using old session")
        _reclaim_connection(c)
    finally:
        env.sleep(sleeptime/2 + 1, "Waiting for grace period to end")
    res = c.open_file(t.word(), fh, claim_type=CLAIM_PREVIOUS,
                      deleg_type=OPEN_DELEGATE_NONE)
    check(res, NFS4ERR_NO_GRACE, "Reclaim after grace period has expired")

@ported40
def testEdge1(t, env):
    """REBOOT with first edge condition from RFC 3530

    FLAGS: reboot ported40
    XDEPEND: MKFILE
    CODE: REBT5-40
    """
    c1 = env.c1
    c1.init_connection()
    # Client 1: lock file
    fh1, stateid1 = c1.create_confirm(t.word(), attrs={FATTR4_MODE:0o666},
                                      access=OPEN4_SHARE_ACCESS_BOTH,
                                      deny=OPEN4_SHARE_DENY_NONE)
    res1 = c1.lock_file(t.word(), fh1, stateid1)
    check(res1, msg="Client 1 locking file")
    # Let lease expire
    sleeptime = c1.getLeaseTime() * 3 // 2
    env.sleep(sleeptime, "Waiting for lock lease to expire")
    # Client 2: come in and grab lock
    c2 = env.c2
    c2.init_connection()
    fh2, stateid2 = c2.open_confirm(t.word(),
                                    access=OPEN4_SHARE_ACCESS_BOTH,
                                    deny=OPEN4_SHARE_DENY_NONE)
    res2 = c2.lock_file(t.word(), fh2, stateid2)
    check(res2, msg="Client 2 grabbing lock from expired client 1")
    # Client2: now unlock and release the file
    res2 = c2.unlock_file(1, fh2, res2.lockid)
    check(res2, msg="Client 2 releasing lock")
    res2 = c2.close_file(t.word(), fh2, stateid2)
    check(res2, msg="Client 2 closing file")
    # Server reboots
    sleeptime = _waitForReboot40(c2, env)
    try:
        # Client 1: Reclaim lock (should not work, since #2 has interfered)
        res1 = c1.compound([])
        check(res1, [NFS4ERR_BADSESSION, NFS4ERR_DEADSESSION],
              "SEQUENCE after reboot")
        _reclaim_connection(c1)
        res1 = c1.open_file(t.word(), fh1, claim_type=CLAIM_PREVIOUS,
                            deleg_type=OPEN_DELEGATE_NONE)
        check(res1, [NFS4ERR_NO_GRACE, NFS4ERR_RECLAIM_BAD],
              "Reclaim lock that has been interfered with")
    finally:
        env.sleep(sleeptime, "Waiting for grace period to end")

@ported40
def testEdge2(t, env):
    """REBOOT with second edge condition from RFC 3530

    FLAGS: reboot ported40
    XDEPEND: MKFILE
    CODE: REBT6
    """
    c1 = env.c1
    c1.init_connection()
    # Client 1: lock file
    fh1, stateid1 = c1.create_confirm(t.word(), attrs={FATTR4_MODE:0o666},
                                      access=OPEN4_SHARE_ACCESS_BOTH,
                                      deny=OPEN4_SHARE_DENY_NONE)
    res1 = c1.lock_file(t.word(), fh1, stateid1)
    check(res1, msg="Client 1 locking file")
    # Server reboots
    sleeptime = _waitForReboot40(c1, env)
    # Let grace period expire
    env.sleep(sleeptime, "Waiting for grace period to end")
    # Client 2: come in and grab lock
    c2 = env.c2
    c2.init_connection()
    fh2, stateid2 = c2.open_confirm(t.word(),
                                    access=OPEN4_SHARE_ACCESS_BOTH,
                                    deny=OPEN4_SHARE_DENY_NONE)
    res2 = c2.lock_file(t.word(), fh2, stateid2)
    check(res2, msg="Client 2 grabbing lock from expired client 1")
    # Client2: now unlock and release the file
    res2 = c2.unlock_file(1, fh2, res2.lockid)
    check(res2, msg="Client 2 releasing lock")
    res2 = c2.close_file(t.word(), fh2, stateid2)
    check(res2, msg="Client 2 closing file")
    # Server reboots
    sleeptime = _waitForReboot40(c2, env)
    try:
        # Client 1: Reclaim lock (should not work, since #2 has interfered)
        res1 = c1.compound([])
        check(res1, [NFS4ERR_BADSESSION, NFS4ERR_DEADSESSION],
              "SEQUENCE after reboot")
        _reclaim_connection(c1)
        res1 = c1.open_file(t.word(), fh1, claim_type=CLAIM_PREVIOUS,
                            deleg_type=OPEN_DELEGATE_NONE)
        check(res1, [NFS4ERR_NO_GRACE, NFS4ERR_RECLAIM_BAD],
              "Reclaim lock that has been interfered with")
    finally:
        env.sleep(sleeptime, "Waiting for grace period to end")

@ported40
def testRootSquash(t, env):
    """REBOOT root squash does not work after grace ends?

    FLAGS: reboot ported40
    XDEPEND: MKFILE MKDIR
    CODE: REBT7
    """
    # Note this assumes we can legally use uid 0...either we are using
    # a secure port or an insecure server
    if env.opts.security != 'sys' or env.opts.uid != 0:
        t.fail_support("Test only works run as root with AUTH_SYS")
    c = env.c1
    c.init_connection()
    c.maketree([t.word()])

    # See if we are using root squashing
    oldowner = c.do_getattr(FATTR4_OWNER, c.homedir + [t.word()])
    oldname = oldowner.split(b'@')[0]
    if oldname == b'root':
        t.fail_support("No root squashing detected")
    print("Detected root squashing: root -> %s" % oldname)

    # Wait for grace period to have *just* expired
    _waitForReboot40(c, env)
    c.init_connection()
    while 1:
        res = c.create_file(t.word(), c.homedir + [t.word(), b'file'])
        check(res, [NFS4_OK, NFS4ERR_GRACE], "Creating file")
        if res.status == NFS4ERR_GRACE:
            env.sleep(1, "Waiting for grace period to *just* finish")
        else:
            break
    fh, stateid = c.confirm(t.word(), res)
    newowner = c.do_getattr(FATTR4_OWNER, fh)
    if newowner != oldowner:
        t.fail("Before reboot, root->%s.  After reboot, root->%s." %
               (oldowner, newowner))

@ported40
def testValidDeleg(t, env):
    """REBOOT with read delegation and reclaim it

    FLAGS: reboot delegations ported40
    XDEPEND: MKFILE
    CODE: REBT8
    """
    c = env.c1
    id = b'pynfs%i_%s' % (os.getpid(), t.word())
    c.init_connection(id, cb_ident=0)
    deleg_info, fh, stateid =_get_deleg(t, c, c.homedir + [t.word()],
                                        None, NFS4_OK)
    sleeptime = _waitForReboot40(c, env)
    try:
        res = c.open_file(t.word(), fh, claim_type=CLAIM_PREVIOUS,
                          deleg_type=OPEN_DELEGATE_NONE)
        check(res, [NFS4ERR_BADSESSION, NFS4ERR_DEADSESSION],
              "Reclaim using old session")
        _reclaim_connection(c, id)
        res = c.open_file(t.word(), fh, claim_type=CLAIM_PREVIOUS,
                       deleg_type=OPEN_DELEGATE_READ)
        check(res, msg="Reclaim using newly created clientid")
        deleg_info = res.resarray[-2].switch.switch.delegation
        if deleg_info.delegation_type != OPEN_DELEGATE_READ:
            t.fail("Could not reclaim read delegation")
    finally:
        env.sleep(sleeptime, "Waiting for grace period to end")
