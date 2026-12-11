from .st_create_session import create_session
from .st_open import open_claim4
from xdrdef.nfs4_const import *

from .environment import check, fail, create_file, open_file, close_file, do_getattrdict, close_file, write_file, read_file, compareTimes
from xdrdef.nfs4_type import *
import nfs_ops
op = nfs_ops.NFS4ops()
import nfs4lib
import threading
import functools
import os
import time
from .compat40 import ported40

def _got_deleg(deleg):
    return (deleg.delegation_type != OPEN_DELEGATE_NONE and
            deleg.delegation_type != OPEN_DELEGATE_NONE_EXT)

def __try_create_file_with_deleg(sess, name, access):
    res = create_file(sess, name, access = access)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    deleg = res.resarray[-2].delegation
    if (not _got_deleg(deleg)):
        res = open_file(sess, name, access = access)
        check(res)
        fh = res.resarray[-1].object
        stateid = res.resarray[-2].stateid
        deleg = res.resarray[-2].delegation
    return (fh, stateid, deleg)

def __create_file_with_deleg(sess, name, access):
    fh, stateid, deleg = __try_create_file_with_deleg(sess, name, access)
    if (not _got_deleg(deleg)):
        fail("Could not get delegation")
    return (fh, stateid, deleg)

def _create_file_with_deleg(sess, name, access):
    fh, stateid, deleg = __create_file_with_deleg(sess, name, access)
    return (fh, stateid)

def _deleg_timestamps_offered(caps):
    """Does the server advertise OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS?

    caps holds FATTR4_SUPPORTED_ATTRS and FATTR4_OPEN_ARGUMENTS.
    """
    if not caps[FATTR4_SUPPORTED_ATTRS] & (1 << FATTR4_OPEN_ARGUMENTS):
        return False
    open_args = caps.get(FATTR4_OPEN_ARGUMENTS)
    if open_args is None:
        return False
    want = open_args.oa_share_access_want
    return bool(want & (1 << OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS))

def _testDeleg(t, env, openaccess, want, breakaccess, sec = None, sec2 = None):
    recall = threading.Event()
    def pre_hook(arg, env):
        recall.stateid = arg.stateid # NOTE this must be done before set()
        recall.cred = env.cred.raw_cred
        env.notify = recall.set # This is called after compound sent to queue
    def post_hook(arg, env, res):
        return res
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t), sec = sec)
    sess1.client.cb_pre_hook(OP_CB_RECALL, pre_hook)
    sess1.client.cb_post_hook(OP_CB_RECALL, post_hook)
    if sec2:
        res = sess1.compound([op.backchannel_ctl(env.c1.prog, sec2)])
        check(res, msg="BACKCHANNEL_CTL")
    fh, stateid = _create_file_with_deleg(sess1, env.testname(t), openaccess | want)
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    claim = open_claim4(CLAIM_NULL, env.testname(t))
    owner = open_owner4(0, b"My Open Owner 2")
    how = openflag4(OPEN4_NOCREATE)
    open_op = op.open(0, breakaccess, OPEN4_SHARE_DENY_NONE, owner, how, claim)
    slot = sess2.compound_async(env.home + [open_op])
    # Wait for recall, and return delegation
    completed = recall.wait(2)
    # Getting here means CB_RECALL reply is in the send queue.
    # Give it a moment to actually be sent
    env.sleep(.1)
    res = sess1.compound([op.putfh(fh), op.delegreturn(recall.stateid)])
    check(res)
    # Now get OPEN reply
    res = sess2.listen(slot)
    check(res, [NFS4_OK, NFS4ERR_DELAY])
    if not completed:
        fail("delegation break not received")
    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    return recall

def testReadDeleg(t, env):
    """Test read delegation handout and return

    FLAGS: open deleg all
    CODE: DELEG1
    """
    _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN4_SHARE_ACCESS_BOTH)

def testWriteDeleg(t, env):
    """Test write delegation handout and return

    FLAGS: writedelegations deleg all
    CODE: DELEG2
    """
    _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ|OPEN4_SHARE_ACCESS_WRITE,
       OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG, OPEN4_SHARE_ACCESS_READ)

def testAnyDeleg(t, env):
    """Test any delegation handout and return

    FLAGS: open deleg all
    CODE: DELEG3
    """
    _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_ANY_DELEG, OPEN4_SHARE_ACCESS_BOTH);

def testNoDeleg(t, env):
    """Test no delegation handout

    FLAGS: open deleg all
    CODE: DELEG4
    """
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    res = create_file(sess1, env.testname(t),
                      access=OPEN4_SHARE_ACCESS_READ |
                      OPEN4_SHARE_ACCESS_WANT_NO_DELEG)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    deleg = res.resarray[-2].delegation
    if deleg.delegation_type == OPEN_DELEGATE_NONE:
        fail("Got no delegation, expected OPEN_DELEGATE_NONE_EXT")
    if deleg.delegation_type != OPEN_DELEGATE_NONE_EXT:
        fail("Got a delegation (type "+str(deleg.delegation_type)+") despite asking for none")
    if deleg.ond_why != WND4_NOT_WANTED:
        fail("Wrong reason ("+str(deleg.ond_why)+") for giving no delegation")
    res = close_file(sess1, fh, stateid=stateid)
    check(res)


def testCBSecParms(t, env):
    """Test auth_sys callbacks

    FLAGS: create_session open deleg all
    CODE: DELEG5
    """
    uid = 17
    gid = 19
    sys_cred = authsys_parms(13, b"fake name", uid, gid, [])
    recall = _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN4_SHARE_ACCESS_BOTH,
        sec = [callback_sec_parms4(AUTH_SYS, sys_cred)])
    if recall.cred.body.uid != uid or recall.cred.body.gid != gid:
        fail("expected callback with uid, gid == %d, %d, got %d, %d"
                % (uid, gid, recall.cred.body.uid, recall.cred.body.gid))

def testCBSecParmsNull(t, env):
    """Test auth_null callbacks

    FLAGS: create_session open deleg all
    CODE: DELEG6
    """
    recall = _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN4_SHARE_ACCESS_BOTH,
        sec = [callback_sec_parms4(AUTH_NONE)])
    if recall.cred.flavor != AUTH_NONE:
        fail("expected callback flavor %d, got %d"
                % (AUTH_NONE, recall.cred.flavor))

def testCBSecParmsChange(t, env):
    """Test changing of auth_sys callbacks with backchannel_ctl

    FLAGS: create_session open deleg backchannel_ctl all
    CODE: DELEG7
    """
    uid1 = 17
    gid1 = 19
    sys_cred1 = cbsp_sy_cred = authsys_parms(13, b"fake name", uid1, gid1, [])
    uid2 = 29
    gid2 = 31
    sys_cred2 = cbsp_sy_cred = authsys_parms(13, b"fake name", uid2, gid2, [])
    recall = _testDeleg(t, env, OPEN4_SHARE_ACCESS_READ,
        OPEN4_SHARE_ACCESS_WANT_READ_DELEG, OPEN4_SHARE_ACCESS_BOTH,
        sec  = [callback_sec_parms4(AUTH_SYS, sys_cred1)],
        sec2 = [callback_sec_parms4(AUTH_SYS, sys_cred2)])
    if recall.cred.body.uid != uid2 or recall.cred.body.gid != gid2:
        fail("expected callback with uid, gid == %d, %d, got %d, %d"
                % (uid2, gid2, recall.cred.body.uid, recall.cred.body.gid))

def testDelegRevocation(t, env):
    """Allow a delegation to be revoked, check that TEST_STATEID and
       FREE_STATEID have the required effect.

    FLAGS: deleg all
    CODE: DELEG8
    """

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t),
            OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG)
    delegstateid = deleg.read.stateid
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    claim = open_claim4(CLAIM_NULL, env.testname(t))
    owner = open_owner4(0, b"My Open Owner 2")
    how = openflag4(OPEN4_NOCREATE)
    open_op = op.open(0, OPEN4_SHARE_ACCESS_WRITE, OPEN4_SHARE_DENY_NONE,
                        owner, how, claim)
    while 1:
        res = sess2.compound(env.home + [open_op, op.getfh()])
        if res.status == NFS4_OK:
            break;
        check(res, [NFS4_OK, NFS4ERR_DELAY])
        # just to keep sess1 renewed.  This is a bit fragile, as we
        # depend on the above compound waiting no longer than the
        # server's lease period:
        res = sess1.compound([])
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid
    res = sess1.compound([op.putfh(fh), op.read(delegstateid, 0, 1000)])
    check(res, NFS4ERR_DELEG_REVOKED, "Read with a revoked delegation")
    slot, seq_op = sess1._prepare_compound({})
    res = sess1.c.compound([seq_op])
    flags = res.resarray[0].sr_status_flags;
    if not(flags & SEQ4_STATUS_RECALLABLE_STATE_REVOKED):
        fail("SEQ4_STATUS_RECALLABLE_STATE_REVOKED should be set after"
             " sucess of open conflicting with delegation")
    flags &= ~SEQ4_STATUS_RECALLABLE_STATE_REVOKED
    if flags:
        print("WARNING: unexpected status flag(s) 0x%x set" % flags);
    res = sess1.update_seq_state(res, slot)
    res = sess1.compound([op.test_stateid([delegstateid])])
    stateid_stat = res.resarray[0].tsr_status_codes[0]
    if stateid_stat != NFS4ERR_DELEG_REVOKED:
        fail("TEST_STATEID on revoked stateid should report status"
             " NFS4ERR_DELEG_REVOKED, instead got %s" %
             nfsstat4[stateid_stat]);
    res = sess1.compound([op.free_stateid(delegstateid)])
    check(res)
    slot, seq_op = sess1._prepare_compound({})
    res = sess1.c.compound([seq_op])
    flags = res.resarray[0].sr_status_flags
    if flags & SEQ4_STATUS_RECALLABLE_STATE_REVOKED:
        fail("SEQ4_STATUS_RECALLABLE_STATE_REVOKED should be cleared after"
             " FREE_STATEID")
    if flags & ~SEQ4_STATUS_RECALLABLE_STATE_REVOKED:
        print("WARNING: unexpected status flag(s) 0x%x set" % flags)

    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    res = close_file(sess2, fh2, stateid=stateid2)
    check(res)

def testWriteOpenvsReadDeleg(t, env):
    """Ensure that a write open prevents granting a read delegation

    FLAGS: deleg all
    CODE: DELEG9
    """

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    owner = b"owner_%s" % env.testname(t)
    res = create_file(sess1, owner, access=OPEN4_SHARE_ACCESS_WRITE)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    access = OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG;
    res = open_file(sess2, owner, access = access)
    check(res)
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid

    deleg = res.resarray[-2].delegation
    if (not _got_deleg(deleg)):
        res = open_file(sess2, owner, access = access)
        fh2 = res.resarray[-1].object
        stateid2 = res.resarray[-2].stateid
        deleg = res.resarray[-2].delegation
    if (_got_deleg(deleg)):
        fail("Granted delegation to a file write-opened by another client")

    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    res = close_file(sess2, fh2, stateid=stateid2)
    check(res)

def testServerSelfConflict3(t, env):
    """DELEGATION test

    Get a read delegation, then do a write open from the same client.
    That should succeed.  Then do a write open from a different client,
    and verify that it breaks the delegation.

    FLAGS: deleg all
    CODE: DELEG23
    """

    recall = threading.Event()
    def pre_hook(arg, env):
        recall.stateid = arg.stateid
        recall.cred = env.cred.raw_cred
        env.notify = recall.set
    def post_hook(arg, env, res):
        return res
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess1.client.cb_pre_hook(OP_CB_RECALL, pre_hook)
    sess1.client.cb_post_hook(OP_CB_RECALL, post_hook)

    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t),
            OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG)
    delegstateid = deleg.read.stateid
    res = open_file(sess1, env.testname(t), access = OPEN4_SHARE_ACCESS_WRITE)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    # XXX: cut-n-paste from _testDeleg; make helper instead:
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))

    claim = open_claim4(CLAIM_NULL, env.testname(t))
    owner = open_owner4(0, b"owner")
    how = openflag4(OPEN4_NOCREATE)
    open_op = op.open(0, OPEN4_SHARE_ACCESS_WRITE,
                      OPEN4_SHARE_DENY_NONE, owner, how, claim)
    slot = sess2.compound_async(env.home + [open_op, op.getfh()])
    completed = recall.wait(2)
    env.sleep(.1)
    res = sess1.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    check(res)
    res = sess2.listen(slot)
    check(res, [NFS4_OK, NFS4ERR_DELAY])
    if res.status == NFS4_OK:
        fh2 = res.resarray[-1].object
        stateid2 = res.resarray[-2].stateid
    else:
        fh2 = None
        stateid2 = None
    if not completed:
        fail("delegation break not received")

    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    if fh2 is not None and stateid2 is not None:
        res = close_file(sess2, fh2, stateid=stateid2)
        check(res)

def _server_now(sess, env, name):
    """Sample the server's clock

    The server may ignore a proxied time that is before the file's
    time_modify and clamp one that is past its own clock (RFC 9754,
    section 5), so use the server's clock rather than this host's:
    create a scratch directory, take its time_modify, and remove it.
    """
    res = sess.compound(env.home + [op.savefh(),
                                    op.create(createtype4(NF4DIR), name,
                                              {FATTR4_MODE: 0o755}),
                                    op.getattr(1<<FATTR4_TIME_MODIFY),
                                    op.restorefh(),
                                    op.remove(name)])
    check(res)
    return res.resarray[-3].obj_attributes[FATTR4_TIME_MODIFY]

def _retry_on_delay(sess, res, ops):
    # SEQUENCE and PUTFH can return NFS4ERR_DELAY too (RFC 8881,
    # Section 15.2), so retry whichever op returned it.
    if res.status == NFS4ERR_DELAY:
        res = sess.compound(ops)
    return res

def _testCbGetattr(t, env, change=0, size=0, extra=[], getattrs=1):
    cb = threading.Event()
    cbattrs = {}
    def getattr_post_hook(arg, env, res):
        res.obj_attributes = cbattrs
        env.notify = cb.set
        return res

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess1.client.cb_post_hook(OP_CB_GETATTR, getattr_post_hook)

    res = sess1.compound([op.putrootfh(),
                          op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS,
                                                          FATTR4_OPEN_ARGUMENTS]))])
    check(res)
    caps = res.resarray[-1].obj_attributes

    openmask = (OPEN4_SHARE_ACCESS_READ  |
                OPEN4_SHARE_ACCESS_WRITE |
                OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG)

    if _deleg_timestamps_offered(caps):
        openmask |= 1<<OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS

    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t), openmask)
    delegtype = deleg.delegation_type
    if delegtype != OPEN_DELEGATE_WRITE_ATTRS_DELEG and delegtype != OPEN_DELEGATE_WRITE:
        fail("Didn't get a write delegation.")
    attrs1 = do_getattrdict(sess1, fh, [FATTR4_CHANGE, FATTR4_SIZE,
                                        FATTR4_TIME_ACCESS, FATTR4_TIME_MODIFY])

    cbattrs[FATTR4_CHANGE] = attrs1[FATTR4_CHANGE]
    cbattrs[FATTR4_SIZE] = attrs1[FATTR4_SIZE]

    if change != 0:
        cbattrs[FATTR4_CHANGE] += 1
        if size > 0:
            cbattrs[FATTR4_SIZE] = size

    if delegtype == OPEN_DELEGATE_WRITE_ATTRS_DELEG:
        cbattrs[FATTR4_TIME_DELEG_ACCESS] = nfstime4(attrs1[FATTR4_TIME_ACCESS].seconds,
                                                     attrs1[FATTR4_TIME_ACCESS].nseconds)
        cbattrs[FATTR4_TIME_DELEG_MODIFY] = nfstime4(attrs1[FATTR4_TIME_MODIFY].seconds,
                                                     attrs1[FATTR4_TIME_MODIFY].nseconds)
        if change != 0:
            cbattrs[FATTR4_TIME_DELEG_ACCESS].seconds += 1
            cbattrs[FATTR4_TIME_DELEG_MODIFY].seconds += 1

    # When the CB_GETATTR reply reports a change, a server that holds
    # no delegated timestamps sets time_modify from its own clock.
    # Move that clock past the value in attrs1 first.
    if change != 0:
        env.sleep(1)

    # create a new client session and do a GETATTR
    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    ops = [op.putfh(fh),
           op.getattr(nfs4lib.list2bitmap([FATTR4_CHANGE, FATTR4_SIZE,
                                           FATTR4_TIME_ACCESS,
                                           FATTR4_TIME_MODIFY] + extra))]
    results = []
    for i in range(getattrs):
        cb.clear()
        slot = sess2.compound_async(ops)

        # wait for the CB_GETATTR
        completed = cb.wait(2)
        res = sess2.listen(slot)
        if completed or i > 0:
            res = _retry_on_delay(sess2, res, ops)
        # Only the first GETATTR has to produce a CB_GETATTR.  A server
        # may answer a later one from what it learned the first time.
        if i == 0:
            first_completed = completed
        if not first_completed or res.status != NFS4_OK:
            break
        results.append(res.resarray[-1].obj_attributes)
    res2 = sess1.compound([op.putfh(fh), op.delegreturn(deleg.write.stateid)])
    check(res2)
    if not first_completed:
        fail("CB_GETATTR not received")
    check(res, msg="PUTFH+GETATTR that triggered CB_GETATTR")
    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    if getattrs == 1:
        return attrs1, results[0]
    return attrs1, results

def testCbGetattrNoChange(t, env):
    """Test CB_GETATTR with no changes

    Get a write delegation, then do a getattr from a second client. Have the
    client regurgitate back the same attrs (indicating no changes). Then test
    that the attrs that the second client gets back match the first.

    FLAGS: deleg all
    CODE: DELEG24
    """
    attrs1, attrs2 = _testCbGetattr(t, env)
    if attrs1[FATTR4_SIZE] != attrs2[FATTR4_SIZE]:
        fail(f"Bad size: {attrs1[FATTR4_SIZE]} != {attrs2[FATTR4_SIZE]}")
    if attrs1[FATTR4_CHANGE] != attrs2[FATTR4_CHANGE]:
        fail(f"Bad change attribute: {attrs1[FATTR4_CHANGE]} != {attrs2[FATTR4_CHANGE]}")
    if compareTimes(attrs1[FATTR4_TIME_MODIFY], attrs2[FATTR4_TIME_MODIFY]) != 0:
        fail(f"Bad modify time: {attrs1[FATTR4_TIME_MODIFY]} != {attrs2[FATTR4_TIME_MODIFY]}")

def testCbGetattrWithChange(t, env):
    """Test CB_GETATTR with simulated changes to file

    Get a write delegation, then do a getattr from a second client. Modify the
    attrs before sending them back to the server. Test that the second client
    sees different attrs than the original one.

    FLAGS: deleg all
    CODE: DELEG25
    """
    attrs1, attrs2 = _testCbGetattr(t, env, change=1, size=5)
    if attrs2[FATTR4_SIZE] != 5:
        fail(f"Bad size: {attrs2[FATTR4_SIZE]} != 5")
    if attrs1[FATTR4_CHANGE] == attrs2[FATTR4_CHANGE]:
        fail(f"Bad change attribute: {attrs1[FATTR4_CHANGE]} == {attrs2[FATTR4_CHANGE]}")
    if compareTimes(attrs1[FATTR4_TIME_MODIFY], attrs2[FATTR4_TIME_MODIFY]) == 0:
        fail(f"Bad modify time: {attrs1[FATTR4_TIME_MODIFY]} == {attrs2[FATTR4_TIME_MODIFY]}")

def testDelegReadAfterClose(t, env):
    """Test read with delegation stateid after close

    Create file with some data. Open the file for read, get delegation, close the file.
    Tesr that reads with delegation stateid still works.

    FLAGS: deleg all
    CODE: DELEG26
    """
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))

    name = env.testname(t)
    owner = b"owner_%s" % name

    # create file with some data
    res = create_file(sess1, owner)
    check(res)

    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    res = write_file(sess1, fh, b'data', 0, stateid)
    check(res)

    res = close_file(sess1, fh, stateid=stateid)
    check(res)


    # open file, get delegation, close the file
    access = OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG;
    res = open_file(sess1, owner, access = access)
    check(res)

    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    if not _got_deleg(res.resarray[-2].delegation):
        fail("Failed to get delegation")
    delegstateid = res.resarray[-2].delegation.read.stateid

    res = close_file(sess1, fh, stateid=stateid)
    check(res)

    # Issue READ with delegation stateid
    res = read_file(sess1, fh, 0, 10, delegstateid)
    check(res)

    # cleanup: return delegation
    res = sess1.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    check(res)

def testCbGetattrAfterSyncWrite(t, env):
    """Test CB_GETATTR after a FILE_SYNC4 WRITE

    1. Client 1 opens a file (getting a write deleg or a write attrs deleg) and
       does a GETATTR
    2. Client 1 does a FILE_SYNC4 WRITE.  If we got a write delegation, it
       follows this up with a GETATTR.  Otherwise we got a write attrs deleg
       and we construct the attrs ourself.
    3. Client 2 does a GETATTR, triggering a CB_GETATTR to client 1.  Client 2
       then does an OPEN, triggering a CB_RECALL to client 1.
    4. Client 1 does a PUTFH|SETATTR|GETATTR|DELEGRETURN if we have a write
       attrs deleg, otherwise it does a PUTFH|GETATTR|DELEGRETURN.

    time_modify should only change between steps 1 and 2.  It should not change
    from steps 2 thru 4.

    FLAGS: deleg all
    CODE: DELEG27
    """
    cb = threading.Event()
    cbattrs = {}
    def getattr_post_hook(arg, env, res):
        res.obj_attributes = cbattrs
        env.notify = cb.set
        return res

    recall = threading.Event()
    def recall_pre_hook(arg, env):
        recall.stateid = arg.stateid
        recall.cred = env.cred.raw_cred
        env.notify = recall.set
    def recall_post_hook(arg, env, res):
        return res

    size = 5

    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess1.client.cb_post_hook(OP_CB_GETATTR, getattr_post_hook)
    sess1.client.cb_pre_hook(OP_CB_RECALL, recall_pre_hook)
    sess1.client.cb_post_hook(OP_CB_RECALL, recall_post_hook)

    res = sess1.compound([op.putrootfh(),
                          op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS,
                                                          FATTR4_OPEN_ARGUMENTS]))])
    check(res)
    caps = res.resarray[-1].obj_attributes

    openmask = (OPEN4_SHARE_ACCESS_READ  |
                OPEN4_SHARE_ACCESS_WRITE |
                OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG)

    if _deleg_timestamps_offered(caps):
        openmask |= 1<<OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS

    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t), openmask)
    delegtype = deleg.delegation_type
    if delegtype != OPEN_DELEGATE_WRITE_ATTRS_DELEG and delegtype != OPEN_DELEGATE_WRITE:
        fail("Didn't get a write delegation.")
    delegstateid = deleg.write.stateid

    attrs1 = do_getattrdict(sess1, fh, [FATTR4_CHANGE, FATTR4_SIZE,
                                        FATTR4_TIME_ACCESS, FATTR4_TIME_MODIFY])

    cbattrs[FATTR4_CHANGE] = attrs1[FATTR4_CHANGE]
    cbattrs[FATTR4_SIZE] = attrs1[FATTR4_SIZE]

    env.sleep(1)
    res = write_file(sess1, fh, b'z' * size, 0, delegstateid)
    check(res)

    if delegtype == OPEN_DELEGATE_WRITE_ATTRS_DELEG:
        now = _server_now(sess1, env, env.testname(t) + b"_clock")
        attrs2 = dict(attrs1)
        attrs2[FATTR4_TIME_ACCESS] = now
        attrs2[FATTR4_TIME_MODIFY] = now
        cbattrs[FATTR4_TIME_DELEG_ACCESS] = nfstime4(now.seconds, now.nseconds)
        cbattrs[FATTR4_TIME_DELEG_MODIFY] = nfstime4(now.seconds, now.nseconds)
    else:
        attrs2 = do_getattrdict(sess1, fh, [FATTR4_CHANGE, FATTR4_SIZE,
                                            FATTR4_TIME_ACCESS, FATTR4_TIME_MODIFY])

    # No need to bump FATTR4_CHANGE because we've already flushed our data
    cbattrs[FATTR4_SIZE] = size

    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    getattr_ops = [op.putfh(fh),
                   op.getattr(1<<FATTR4_CHANGE |
                              1<<FATTR4_SIZE |
                              1<<FATTR4_TIME_ACCESS |
                              1<<FATTR4_TIME_MODIFY)]
    slot = sess2.compound_async(getattr_ops)

    completed = cb.wait(2)
    if not completed:
        fail("CB_GETATTR not received")

    res = _retry_on_delay(sess2, sess2.listen(slot), getattr_ops)
    check(res, msg="PUTFH+GETATTR that triggered CB_GETATTR")
    attrs3 = res.resarray[-1].obj_attributes

    claim = open_claim4(CLAIM_NULL, env.testname(t))
    owner = open_owner4(0, b"owner")
    how = openflag4(OPEN4_NOCREATE)
    open_op = op.open(0, OPEN4_SHARE_ACCESS_WRITE,
                      OPEN4_SHARE_DENY_NONE, owner, how, claim)
    slot = sess2.compound_async(env.home + [open_op, op.getfh()])
    completed = recall.wait(2)
    if not completed:
        fail("CB_RECALL not received")

    env.sleep(.1)

    # Note if we have a write attrs deleg we should do a setattr before the
    # delegreturn (see RFC 9754, section 5).  The server may reject the
    # proxied times with NFS4ERR_DELAY, so retry a few times.
    ops = [op.putfh(fh),
           *([op.setattr(delegstateid,
                         {FATTR4_TIME_DELEG_ACCESS: cbattrs[FATTR4_TIME_DELEG_ACCESS],
                          FATTR4_TIME_DELEG_MODIFY: cbattrs[FATTR4_TIME_DELEG_MODIFY]})]
               if delegtype == OPEN_DELEGATE_WRITE_ATTRS_DELEG else []),
           op.getattr(1<<FATTR4_CHANGE |
                      1<<FATTR4_SIZE |
                      1<<FATTR4_TIME_ACCESS |
                      1<<FATTR4_TIME_MODIFY),
           op.delegreturn(delegstateid)]
    for i in range(5):
        res = sess1.compound(ops)
        if res.status != NFS4ERR_DELAY:
            break
        env.sleep(1)
    check(res)
    attrs4 = res.resarray[-2].obj_attributes

    res = sess2.listen(slot)
    check(res, [NFS4_OK, NFS4ERR_DELAY])
    if res.status == NFS4_OK:
        fh2 = res.resarray[-1].object
        stateid2 = res.resarray[-2].stateid
    else:
        fh2 = None
        stateid2 = None

    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    if fh2 is not None and stateid2 is not None:
        res = close_file(sess2, fh2, stateid=stateid2)
        check(res)

    if compareTimes(attrs1[FATTR4_TIME_MODIFY], attrs2[FATTR4_TIME_MODIFY]) == 0:
        fail(f"mtime before write ({attrs1[FATTR4_TIME_MODIFY]}) == "
             f"mtime after write ({attrs2[FATTR4_TIME_MODIFY]})")
    if compareTimes(attrs2[FATTR4_TIME_MODIFY], attrs3[FATTR4_TIME_MODIFY]) != 0:
        fail(f"mtime after write ({attrs2[FATTR4_TIME_MODIFY]}) != "
             f"mtime seen by second client ({attrs3[FATTR4_TIME_MODIFY]})")
    if compareTimes(attrs2[FATTR4_TIME_MODIFY], attrs4[FATTR4_TIME_MODIFY]) != 0:
        fail(f"mtime after write ({attrs2[FATTR4_TIME_MODIFY]}) != "
             f"mtime from delegreturn ({attrs4[FATTR4_TIME_MODIFY]})")

# Attributes that a stat-based cache (e.g. git's index) records
_STAT_ATTRS = [FATTR4_CHANGE, FATTR4_SIZE, FATTR4_TIME_MODIFY, FATTR4_TIME_METADATA]

def _check_stat_same(before, after, when, change=True, modify=True,
                     metadata=True, coarse=False):
    for attr, name, compare in ((FATTR4_CHANGE, "change", change),
                                (FATTR4_SIZE, "size", True),
                                (FATTR4_TIME_MODIFY, "time_modify", modify),
                                (FATTR4_TIME_METADATA, "time_metadata",
                                 metadata)):
        if not compare:
            continue
        if attr not in before or attr not in after:
            fail(f"{name} was not returned {when}")
        if attr in (FATTR4_CHANGE, FATTR4_SIZE):
            same = before[attr] == after[attr]
        elif coarse and attr == FATTR4_TIME_MODIFY:
            # after may be before rounded down by the filesystem
            same = _time_applied(after[attr], before[attr])
        else:
            same = compareTimes(before[attr], after[attr]) == 0
        if not same:
            fail(f"{name} moved {when}: {before[attr]} -> {after[attr]}")

def _time_applied(held, ts):
    """Was the delegated time ts stored, allowing for timestamp granularity?

    ts is a time from the server's clock. When it has zero nanoseconds,
    the filesystem stamps whole seconds and may round the stored value
    down, so accept anything up to two seconds before ts. Otherwise the
    stored value must equal ts: a server that ignored the delegated
    time and kept its own stamp, a fraction of a second earlier, must
    not pass.
    """
    diff = ((ts.seconds - held.seconds) * 1000000000 +
            (ts.nseconds - held.nseconds))
    if ts.nseconds != 0:
        return diff == 0
    return 0 <= diff < 2000000000

def _deleg_times_open(t, env, cbattrs=None, cb=None):
    """Create a file and get an OPEN_DELEGATE_WRITE_ATTRS_DELEG delegation

    If cb is given, CB_GETATTR is answered with cbattrs, and sets cb.
    """
    sess = env.c1.new_client_session(b"%s_1" % env.testname(t))
    if cb is not None:
        def getattr_post_hook(arg, env, res):
            res.obj_attributes = cbattrs
            env.notify = cb.set
            return res
        sess.client.cb_post_hook(OP_CB_GETATTR, getattr_post_hook)

    res = sess.compound([op.putrootfh(),
                         op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS,
                                                         FATTR4_OPEN_ARGUMENTS]))])
    check(res)
    caps = res.resarray[-1].obj_attributes
    if not _deleg_timestamps_offered(caps):
        t.fail_support("Server doesn't offer delegated timestamps")
    for attr, name in ((FATTR4_TIME_MODIFY, "time_modify"),
                       (FATTR4_TIME_METADATA, "time_metadata"),
                       (FATTR4_TIME_DELEG_ACCESS, "time_deleg_access"),
                       (FATTR4_TIME_DELEG_MODIFY, "time_deleg_modify")):
        if not caps[FATTR4_SUPPORTED_ATTRS] & (1 << attr):
            t.fail_support(f"Server doesn't support {name}")

    openmask = (OPEN4_SHARE_ACCESS_READ |
                OPEN4_SHARE_ACCESS_WRITE |
                OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG |
                OPEN4_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS)
    fh, stateid, deleg = __try_create_file_with_deleg(sess, env.testname(t),
                                                      openmask)
    if not _got_deleg(deleg):
        res = close_file(sess, fh, stateid=stateid)
        check(res)
        t.fail_support("Didn't get a delegation")
    if deleg.delegation_type != OPEN_DELEGATE_WRITE_ATTRS_DELEG:
        if deleg.delegation_type in (OPEN_DELEGATE_READ,
                                     OPEN_DELEGATE_READ_ATTRS_DELEG):
            delegstateid = deleg.read.stateid
        else:
            delegstateid = deleg.write.stateid
        _deleg_times_release(sess, fh, stateid, delegstateid)
        t.fail_support("Didn't get a write delegation with delegated timestamps")
    return sess, fh, stateid, deleg.write.stateid

def _deleg_times_release(sess, fh, stateid, delegstateid):
    """Return the delegation and close the file before giving up on a test

    The results are not checked, so that the caller reports why it gave up.
    """
    sess.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    close_file(sess, fh, stateid=stateid)

def _deleg_times_guard(sess, fh, stateid, delegstateid, func, *args):
    """Call func(*args), and release the delegation and open if it raises"""
    try:
        func(*args)
    except Exception:
        # The release can raise on a transport error. Do not let that
        # replace the failure that brought us here.
        try:
            _deleg_times_release(sess, fh, stateid, delegstateid)
        except Exception:
            pass
        raise

def _deleg_times_return(t, sess, env, fh, stateid, delegstateid, ts):
    """Return the delegation the way the Linux client does

    PUTFH|SETATTR(delegated times)|GETATTR|DELEGRETURN. Returns the GETATTR
    result: the last attributes seen while the delegation was held.
    """
    ops = [op.putfh(fh),
           op.setattr(delegstateid, {FATTR4_TIME_DELEG_ACCESS: ts,
                                     FATTR4_TIME_DELEG_MODIFY: ts}),
           op.getattr(nfs4lib.list2bitmap(_STAT_ATTRS)),
           op.delegreturn(delegstateid)]
    # RFC 9754, section 5: the server may reject the proxied times with
    # NFS4ERR_DELAY instead of accepting them. Only a DELAY that left the
    # SETATTR unapplied is retried: from SEQUENCE, so nothing ran, or from
    # the SETATTR itself. A compound stops at its first failing op, so the
    # last result names it. After a later op fails, the SETATTR has
    # already taken effect and must not be sent again.
    def delayed(res):
        return (res.status == NFS4ERR_DELAY and
                res.resarray[-1].resop in (OP_SEQUENCE, OP_SETATTR))

    # compound() resends the whole compound on NFS4ERR_DELAY unless told not to
    res = sess.compound(ops, handle_state_errors=False)
    for _ in range(4):
        if not delayed(res):
            break
        env.sleep(1)
        res = sess.compound(ops, handle_state_errors=False)
    if delayed(res):
        t.fail_support("Server kept answering NFS4ERR_DELAY to the "
                       "delegated times")
    check(res)
    return res.resarray[-2].obj_attributes

def _testDelegTimesStable(t, env, early_stamp=False, observe=False):
    cb = threading.Event()
    cbattrs = {}

    sess1, fh, stateid, delegstateid = _deleg_times_open(t, env, cbattrs, cb)
    _deleg_times_guard(sess1, fh, stateid, delegstateid,
                       _deleg_times_stable_checks, t, env, sess1, fh, stateid,
                       delegstateid, cb, cbattrs, early_stamp, observe)

def _deleg_times_stable_checks(t, env, sess1, fh, stateid, delegstateid,
                               cb, cbattrs, early_stamp, observe):
    size = 5

    # A client stamps mtime when the application writes, which is before
    # the WRITE reaches the server
    if early_stamp:
        ts = _server_now(sess1, env, env.testname(t) + b"_clock")
        env.sleep(.1)
    res = write_file(sess1, fh, b'z' * size, 0, delegstateid)
    check(res)
    if early_stamp:
        attrs = do_getattrdict(sess1, fh, [FATTR4_TIME_MODIFY])
        wrote = attrs[FATTR4_TIME_MODIFY]
    else:
        env.sleep(.1)
        ts = _server_now(sess1, env, env.testname(t) + b"_clock")

    if observe:
        # The holder has modified the file, so report a change attribute
        # that differs from the server's, as a client that tracks its
        # own change attribute does
        attrs1 = do_getattrdict(sess1, fh, [FATTR4_CHANGE])
        cbattrs[FATTR4_CHANGE] = attrs1[FATTR4_CHANGE] + 1
        cbattrs[FATTR4_SIZE] = size
        cbattrs[FATTR4_TIME_DELEG_ACCESS] = ts
        cbattrs[FATTR4_TIME_DELEG_MODIFY] = ts

        sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
        getattr_ops = [op.putfh(fh),
                       op.getattr(nfs4lib.list2bitmap(_STAT_ATTRS))]
        slot = sess2.compound_async(getattr_ops)
        completed = cb.wait(2)
        # The server may hold the GETATTR until the delegation is returned,
        # so don't wait for the reply if CB_GETATTR never arrived
        if not completed:
            fail("CB_GETATTR not received")
        res = _retry_on_delay(sess2, sess2.listen(slot), getattr_ops)
        check(res, msg="PUTFH+GETATTR that triggered CB_GETATTR")
        seen = res.resarray[-1].obj_attributes

    held = _deleg_times_return(t, sess1, env, fh, stateid, delegstateid, ts)
    after = do_getattrdict(sess1, fh, _STAT_ATTRS)
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

    # A server may ignore a proxied time_modify that is before the file's
    if not early_stamp and not _time_applied(held[FATTR4_TIME_MODIFY], ts):
        fail(f"delegated time_modify not applied: {held[FATTR4_TIME_MODIFY]} != {ts}")
    if early_stamp and compareTimes(held[FATTR4_TIME_MODIFY], wrote) < 0:
        fail(f"time_modify went backwards: {wrote} -> "
             f"{held[FATTR4_TIME_MODIFY]}")
    if observe:
        # RFC 9754, section 5: the SETATTR may advance time_metadata and,
        # in turn, change, so neither is compared. A time_modify that
        # predates the file's own is ignored by the SETATTR, so the
        # server need not have shown it to the second client either.
        _check_stat_same(seen, held, "when the holder set the times it "
                         "reported in CB_GETATTR", change=False,
                         modify=not early_stamp, metadata=False, coarse=True)
    _check_stat_same(held, after, "after DELEGRETURN")

def testDelegTimesReturn(t, env):
    """Attributes seen under a timestamp delegation survive DELEGRETURN

    Get a write delegation with delegated timestamps, WRITE, then set a
    delegated time_modify later than the server's WRITE stamp, GETATTR and
    DELEGRETURN. A GETATTR after DELEGRETURN must report the same change,
    size, time_modify and time_metadata.

    FLAGS: deleg all
    CODE: DELEG28
    """
    _testDelegTimesStable(t, env)

def testDelegTimesReturnEarlyStamp(t, env):
    """Delegated time_modify before the WRITE stamp survives DELEGRETURN

    As DELEG28, but the delegated time_modify predates the server's WRITE
    stamp, as when a client stamps on write(2) and flushes later.

    FLAGS: deleg all
    CODE: DELEG29
    """
    _testDelegTimesStable(t, env, early_stamp=True)

def testDelegTimesCbGetattr(t, env):
    """Attributes seen through CB_GETATTR survive the holder's return

    Get a write delegation with delegated timestamps and WRITE. A second
    client's GETATTR triggers CB_GETATTR, which reports a time_modify later
    than the server's WRITE stamp. The holder then sets that same time and
    returns the delegation. The second client's view, the holder's last
    view and a GETATTR after DELEGRETURN must all match.

    FLAGS: deleg all
    CODE: DELEG30
    """
    _testDelegTimesStable(t, env, observe=True)

def testDelegTimesCbGetattrEarlyStamp(t, env):
    """CB_GETATTR time_modify before the WRITE stamp survives the return

    As DELEG30, but the time_modify the holder reports predates the
    server's WRITE stamp, as when a client stamps on write(2) and flushes
    later.

    FLAGS: deleg all
    CODE: DELEG31
    """
    _testDelegTimesStable(t, env, early_stamp=True, observe=True)

def testDelegTimesTruncate(t, env):
    """Delegated times set after a truncate survive DELEGRETURN

    Get a write delegation with delegated timestamps, WRITE, then truncate
    with a size-changing SETATTR, which has the server stamp c/mtime. Set a
    delegated time_modify later than that stamp, GETATTR and DELEGRETURN.
    A GETATTR after DELEGRETURN must report the same attributes.

    FLAGS: deleg all
    CODE: DELEG32
    """
    sess1, fh, stateid, delegstateid = _deleg_times_open(t, env)
    _deleg_times_guard(sess1, fh, stateid, delegstateid,
                       _deleg_times_truncate_checks, t, env, sess1, fh,
                       stateid, delegstateid)

def _deleg_times_truncate_checks(t, env, sess1, fh, stateid, delegstateid):
    res = write_file(sess1, fh, b'z' * 5, 0, delegstateid)
    check(res)
    res = sess1.compound([op.putfh(fh), op.setattr(delegstateid, {FATTR4_SIZE: 0})])
    check(res)
    env.sleep(.1)
    ts = _server_now(sess1, env, env.testname(t) + b"_clock")

    held = _deleg_times_return(t, sess1, env, fh, stateid, delegstateid, ts)
    after = do_getattrdict(sess1, fh, _STAT_ATTRS)
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

    if held[FATTR4_SIZE] != 0:
        fail(f"Bad size: {held[FATTR4_SIZE]} != 0")
    if not _time_applied(held[FATTR4_TIME_MODIFY], ts):
        fail(f"delegated time_modify not applied: {held[FATTR4_TIME_MODIFY]} != {ts}")
    _check_stat_same(held, after, "after DELEGRETURN")

def _testDelegBreak(t, env, access, break_ops, before=None):
    """Get a delegation on a new file with sess1, then send break_ops(fh)
    from sess2 and check that the delegation is recalled.

    before(sess1, fh, stateid), when given, runs between getting the
    delegation and sending break_ops, and returns the stateid to close
    at the end, or None when it has closed the file itself.
    """
    recall = threading.Event()
    def pre_hook(arg, env):
        recall.stateid = arg.stateid # NOTE this must be done before set()
        env.notify = recall.set # This is called after compound sent to queue
    def post_hook(arg, env, res):
        return res
    sess1 = env.c1.new_client_session(b"%s_1" % env.testname(t))
    sess1.client.cb_pre_hook(OP_CB_RECALL, pre_hook)
    sess1.client.cb_post_hook(OP_CB_RECALL, post_hook)
    fh, stateid, deleg = __create_file_with_deleg(sess1, env.testname(t), access)
    if deleg.delegation_type == OPEN_DELEGATE_READ:
        delegstateid = deleg.read.stateid
    else:
        delegstateid = deleg.write.stateid
    if before is not None:
        stateid = before(sess1, fh, stateid)

    sess2 = env.c1.new_client_session(b"%s_2" % env.testname(t))
    slot = sess2.compound_async(break_ops(fh))
    completed = recall.wait(2)
    # Getting here means CB_RECALL reply is in the send queue.
    # Give it a moment to actually be sent
    env.sleep(.1)
    res = sess1.compound([op.putfh(fh), op.delegreturn(delegstateid)])
    check(res)
    res = sess2.listen(slot)
    if not completed:
        fail("delegation not recalled")
    check(res, [NFS4_OK, NFS4ERR_DELAY])
    if stateid is not None:
        res = close_file(sess1, fh, stateid=stateid)
        check(res)
    return sess2, res

def testDenyReadOpenRecallsReadDeleg(t, env):
    """An OPEN that denies reads recalls another client's read delegation

    The holder closes its open first, so it holds only the delegation.
    RFC 8881 section 18.16.4: for a read delegation, an open is
    conflicting if "The value of share_deny specifies
    OPEN4_SHARE_DENY_READ or OPEN4_SHARE_DENY_BOTH", and "the
    delegation(s) MUST be recalled".

    FLAGS: open deleg all
    CODE: DELEG33
    """
    def close_open(sess1, fh, stateid):
        res = close_file(sess1, fh, stateid=stateid)
        check(res)
        return None
    def deny_read_open(fh):
        claim = open_claim4(CLAIM_NULL, env.testname(t))
        owner = open_owner4(0, b"My Open Owner 2")
        how = openflag4(OPEN4_NOCREATE)
        return env.home + [op.open(0, OPEN4_SHARE_ACCESS_READ,
                                   OPEN4_SHARE_DENY_READ, owner, how, claim),
                           op.getfh()]
    sess2, res = _testDelegBreak(t, env, OPEN4_SHARE_ACCESS_READ |
                                 OPEN4_SHARE_ACCESS_WANT_READ_DELEG,
                                 deny_read_open, before=close_open)
    if res.status == NFS4_OK:
        res = close_file(sess2, res.resarray[-1].object,
                         stateid=res.resarray[-2].stateid)
        check(res)

def testSetattrRecallsReadDeleg(t, env):
    """A SETATTR of time_modify recalls another client's read delegation

    RFC 8881 section 18.30.4: "If the object whose attributes are being
    changed has a file delegation that is held by a client other than
    the one doing the SETATTR, the delegation(s) must be recalled".
    Section 10.4 lets only time_access change under a read delegation.

    FLAGS: setattr deleg all
    CODE: DELEG34
    """
    sess = env.c1.new_client_session(env.testname(t))
    res = sess.compound(env.home + [op.getattr(1 << FATTR4_SUPPORTED_ATTRS)])
    check(res)
    if not res.resarray[-1].obj_attributes[FATTR4_SUPPORTED_ATTRS] & \
       (1 << FATTR4_TIME_MODIFY_SET):
        t.fail_support("time_modify_set not supported")
    def set_mtime(fh):
        return [op.putfh(fh),
                op.setattr(env.stateid0, {FATTR4_TIME_MODIFY_SET:
                                          settime4(SET_TO_SERVER_TIME4)})]
    _testDelegBreak(t, env, OPEN4_SHARE_ACCESS_READ |
                    OPEN4_SHARE_ACCESS_WANT_READ_DELEG, set_mtime)

def testLockHolderDelegRecall(t, env):
    """A conflicting OPEN recalls a read delegation whose holder has a lock

    The delegation holder takes a read lock on the file, then a second
    client opens the file for writing.  RFC 8881 section 18.16.4: an
    open with OPEN4_SHARE_ACCESS_WRITE conflicts with a read delegation,
    and "the delegation(s) MUST be recalled".  The holder's lock does
    not change that.

    FLAGS: open deleg all
    CODE: DELEG35
    """
    # The holder releases the lock and closes the file at the end, so
    # lock_file returns None and _testDelegBreak does not close it.
    state = {}
    def lock_file(sess1, fh, stateid):
        otlo = open_to_lock_owner4(0, stateid, 0, lock_owner4(0, b"lock1"))
        locker = locker4(open_owner=otlo, new_lock_owner=True)
        res = sess1.compound([op.putfh(fh),
                              op.lock(READ_LT, False, 0, NFS4_UINT64_MAX,
                                      locker)])
        check(res)
        state.update(sess1=sess1, fh=fh, stateid=stateid,
                     lock_stateid=res.resarray[-1].lock_stateid)
        return None
    def write_open(fh):
        claim = open_claim4(CLAIM_NULL, env.testname(t))
        owner = open_owner4(0, b"My Open Owner 2")
        how = openflag4(OPEN4_NOCREATE)
        return env.home + [op.open(0, OPEN4_SHARE_ACCESS_WRITE,
                                   OPEN4_SHARE_DENY_NONE, owner, how, claim),
                           op.getfh()]
    sess2, res = _testDelegBreak(t, env, OPEN4_SHARE_ACCESS_READ |
                                 OPEN4_SHARE_ACCESS_WANT_READ_DELEG,
                                 write_open, before=lock_file)
    if res.status == NFS4_OK:
        res = close_file(sess2, res.resarray[-1].object,
                         stateid=res.resarray[-2].stateid)
        check(res)
    sess1, fh = state['sess1'], state['fh']
    res = sess1.compound([op.putfh(fh),
                          op.locku(READ_LT, 0, state['lock_stateid'], 0,
                                   NFS4_UINT64_MAX)])
    check(res)
    res = close_file(sess1, fh, stateid=state['stateid'])
    check(res)

def testNoDelegWithoutBackchannel(t, env):
    """No delegation is granted to a client without a backchannel

    The client's only session is created without
    CREATE_SESSION4_FLAG_CONN_BACK_CHAN, so the server cannot recall a
    delegation.  RFC 8881 section 10.2: "A server avoids delegating
    responsibilities until it has determined that the backchannel
    exists."

    FLAGS: deleg all
    CODE: DELEG36
    """
    c = env.c1.new_client(env.testname(t))
    sess = c.create_session(flags=0)
    res = sess.compound([op.reclaim_complete(FALSE)])
    check(res)
    access = OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG
    res = create_file(sess, env.testname(t), access=access)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    deleg = res.resarray[-2].delegation
    if not _got_deleg(deleg):
        # Some servers grant a delegation only on a second open
        res = open_file(sess, env.testname(t), access=access)
        check(res)
        stateid = res.resarray[-2].stateid
        deleg = res.resarray[-2].delegation
    if _got_deleg(deleg):
        if deleg.delegation_type in (OPEN_DELEGATE_READ,
                                     OPEN_DELEGATE_READ_ATTRS_DELEG):
            delegstateid = deleg.read.stateid
        else:
            delegstateid = deleg.write.stateid
        res = sess.compound([op.putfh(fh), op.delegreturn(delegstateid)])
        check(res)
        fail("Granted a delegation to a client with no backchannel")
    res = close_file(sess, fh, stateid=stateid)
    check(res)

def _checkCbGetattrAllAttrs(t, env, change, size):
    extra = [FATTR4_TYPE, FATTR4_MODE, FATTR4_NUMLINKS, FATTR4_FILEID]
    attrs1, attrs2 = _testCbGetattr(t, env, change=change, size=size,
                                    extra=extra)
    missing = [nfs4lib.bitnum2attr.get(a, str(a)) for a in
               [FATTR4_CHANGE, FATTR4_SIZE, FATTR4_TIME_MODIFY] + extra
               if a not in attrs2]
    # pynfs takes the strictest reading.  RFC 8881 section 5.8.2 lists
    # mode, numlinks and fileid as RECOMMENDED, so a server need not
    # support them, and this check does not read supported_attrs.
    # There is no 4.0 original.
    if missing:
        fail("GETATTR after CB_GETATTR did not return %s" % ", ".join(missing))

def testCbGetattrAllAttrsNoChange(t, env):
    """GETATTR after CB_GETATTR returns every requested attribute

    The holder reports that it has not modified the file.  RFC 8881
    section 18.7.3: "The server MUST return a value for each attribute
    that the client requests if the attribute is supported by the server
    for the target file system."  type, mode, numlinks and fileid are
    supported by every server that runs the maketree setup.

    FLAGS: deleg all
    CODE: DELEG37
    """
    _checkCbGetattrAllAttrs(t, env, change=0, size=0)

def testCbGetattrAllAttrsWithChange(t, env):
    """GETATTR after a CB_GETATTR that shows a change returns every attribute

    As DELEG37, but the holder reports that it has modified the file.

    FLAGS: deleg all
    CODE: DELEG38
    """
    _checkCbGetattrAllAttrs(t, env, change=1, size=5)

def testCbGetattrChangeIncreases(t, env):
    """Each GETATTR of a file modified under a write delegation gets a new change

    A second client sends GETATTR twice.  Both times the holder answers
    the CB_GETATTR with a change attribute that shows modified data.
    RFC 8881 section 10.4.3: "the server must assume that the file has
    been modified yet again, and MUST take care to ensure that the new
    nsc it constructs and returns is greater than the previous nsc it
    returned."

    FLAGS: deleg all
    CODE: DELEG39
    """
    attrs1, results = _testCbGetattr(t, env, change=1, size=5, getattrs=2)
    if len(results) < 2:
        fail("second GETATTR failed or got no CB_GETATTR")
    first = results[0][FATTR4_CHANGE]
    second = results[1][FATTR4_CHANGE]
    if second <= first:
        fail("change attribute did not increase: %d then %d" % (first, second))

#
# Tests ported from nfs4.0/servertests/st_delegation.py.  The tests keep
# their 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.  A 4.0 code that this file already uses gets the
# suffix -40.  These 4.0 tests are not ported:
# - DELEG1 and DELEG11 recall a read and a write delegation with a
#   conflicting OPEN.  DELEG1 and DELEG2 of this file do the same.
# - DELEG3a and DELEG13a answer CB_RECALL with NFS4ERR_RESOURCE, which
#   NFSv4.1 does not define (RFC 8881 section 15.1).
# - DELEG6 sends RENEW and DELEG9 sends SETCLIENTID.  NFSv4.1 servers
#   MUST NOT implement either (RFC 8881 section 15.2).
#

# The 4.0 client shares one reply unpacker between threads, and _lock
# keeps _recall from using it during a conflicting operation.  The 4.1
# client unpacks each reply on its own, and its COMPOUND retries
# NFS4ERR_DELAY itself, so holding a lock across the conflicting
# operation would keep _recall from sending DELEGRETURN.  The ported
# tests use a lock that never blocks.
class _NoLock(object):
    def acquire(self):
        pass

    def release(self):
        pass

_lock = _NoLock()

# The 4.0 tests talk to a callback server of their own.  c.cb_server
# counts CB_RECALLs (opcounts), set_cb_recall() names a function to run
# and a status to return when a recall arrives, and get_recall_res()
# gives back what the function returned.  The tests tell their client
# IDs apart by callback_ident (c.cbid).  NFSv4.1 sends callbacks over
# the session backchannel, and callback_ident "is superfluous in NFSv4.1
# and MUST be ignored by the client" (RFC 8881 section 2.10.2.1).
# _CBServer40 offers the 4.0 interface through the 4.1 callback hooks,
# with hooks for each client ID, and this file's ported40 adds it to c1
# and c2.

class _Holder40(object):
    """A client as it was when it got its delegation: COMPOUNDs go to the
    session of that client ID, which owns the delegation stateid"""
    def __init__(self, c, sess):
        self._c = c
        self._sess = sess

    def compound(self, ops, **kwargs):
        return self._sess.compound(ops, **kwargs)

    def __getattr__(self, attr):
        return getattr(self._c, attr)

class _CBServer40(object):
    """The 4.0 suite's CBServer interface, over the 4.1 callback hooks"""
    def __init__(self):
        self.lock = threading.Lock()
        self.opcounts = {OP_CB_GETATTR: 0, OP_CB_RECALL: 0}
        self.recall_funct = {}
        self.recall_return = {}
        self.recall_res = {}

    def set_cb_recall(self, cbid, funct, ret):
        with self.lock:
            self.recall_funct[cbid] = funct
            self.recall_return[cbid] = ret

    def get_recall_res(self, cbid):
        with self.lock:
            return self.recall_res.get(cbid, None)

    def hook(self, c, cbid):
        """Answer CB_RECALLs to the current client ID of c as cbid"""
        holder = _Holder40(c, c.sess)
        def pre_hook(arg, env):
            with self.lock:
                self.opcounts[OP_CB_RECALL] += 1
                funct = self.recall_funct.get(cbid, None)
                self.recall_funct[cbid] = None
            if funct is not None:
                res = funct(holder, arg, cbid)
                with self.lock:
                    self.recall_res[cbid] = res
        def post_hook(arg, env, res):
            with self.lock:
                status = self.recall_return.get(cbid, NFS4_OK)
                self.recall_return[cbid] = NFS4_OK
            return status
        c.sess.client.cb_pre_hook(OP_CB_RECALL, pre_hook)
        c.sess.client.cb_post_hook(OP_CB_RECALL, post_hook)

def _set_recall40(c, method):
    """Accept the 4.0 set_recall arguments of create_file and open_file"""
    @functools.wraps(method)
    def wrapper(*args, set_recall=False, recall_funct=None,
                recall_return=NFS4_OK, **kwargs):
        if set_recall:
            c.cb_server.set_cb_recall(c.cbid, recall_funct, recall_return)
        return method(*args, **kwargs)
    return wrapper

def _add_cb_server(c):
    c.want_deleg = True
    c.cb_server = _CBServer40()
    c.cbid = 0
    init_connection = c.init_connection
    def init_connection40(id=None, verifier=None, cb_ident=None):
        res = init_connection(id, verifier, cb_ident)
        c.cbid += 1
        c.cb_server.hook(c, c.cbid)
        return res
    c.init_connection = init_connection40
    c.create_file = _set_recall40(c, c.create_file)
    c.open_file = _set_recall40(c, c.open_file)

def ported40(test, _ported40=ported40):
    """compat40's ported40, plus the 4.0 callback interface on c1 and c2"""
    @functools.wraps(test)
    def with_cb(t, env):
        _add_cb_server(env.c1)
        _add_cb_server(env.c2)
        return test(t, env)
    return _ported40(with_cb)

class _handle_error(object):
    def __init__(self, c, res, ops):
        self.c = c
        self.res = res
        self.ops = ops

    def run(self):
        if self.res.status != NFS4_OK:
            time.sleep(2)
            _lock.acquire()
            try:
                self.c.compound(self.ops)
            except Exception as e:
                print("CALLBACK error in _recall:", e)
                pass
            _lock.release()

def _recall(c, thisop, cbid):
    # Note this will be run in the cb_server thread, not the tester thread
    ops = [op.putfh(thisop.opcbrecall.fh),
           op.delegreturn(thisop.opcbrecall.stateid)]
    _lock.acquire()
    try:
        res = c.compound(ops)
    except Exception as e:
        print("CALLBACK error in _recall:", e)
        res = None
    _lock.release()
    if res is not None and res.status != NFS4_OK:
        t_error = _handle_error(c, res, ops)
        t = threading.Thread(target=t_error.run)
        t.setDaemon(1)
        t.start()
    return res

def _cause_recall(t, env):
    c = env.c2
    c.init_connection()
    sleeptime = 1
    while 1:
        # need lock around this to prevent _recall from
        # calling c.unpacker.reset while open is still unpacking
        _lock.acquire()
        res = c.open_file(b'newowner', c.homedir + [t.word()],
                          access=OPEN4_SHARE_ACCESS_WRITE,
                          deny=OPEN4_SHARE_DENY_NONE)
        _lock.release()
        if res.status == NFS4_OK: break
        check(res, [NFS4_OK, NFS4ERR_DELAY], "Open which causes recall")
        env.sleep(sleeptime, 'Got NFS4ERR_DELAY on open')
    return c.confirm(b'newowner', res)

def _verify_cb_occurred(t, c, count, cbid=None):
    # The 4.0 original always uses c.cbid.  Under NFSv4.1 a test can call
    # init_connection() again to send the conflicting operation from a new
    # client ID, which changes c.cbid, so such a test passes the cbid of
    # the client ID that held the delegation.
    if cbid is None:
        cbid = c.cbid
    newcount = c.cb_server.opcounts[OP_CB_RECALL]
    if newcount <= count:
        t.fail("Recall for callback_ident=%i never occurred" % cbid)
    res = c.cb_server.get_recall_res(cbid)
    if res is not None:
        check(res, msg="DELEGRETURN")

def _get_deleg(t, c, path, funct=None, response=NFS4_OK, write=False,
               deny=OPEN4_SHARE_DENY_NONE):
    time.sleep(0.5) # Give server time to check callback path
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
                        set_recall=True, attrs={FATTR4_MODE: 0o666},
                        recall_funct=funct, recall_return=response)
    check(res)
    fh, stateid = c.confirm(t.word(), res)
    # Check for delegation
    deleg_info = res.resarray[-2].switch.switch.delegation
    if deleg_info.delegation_type == deleg:
        return deleg_info, fh, stateid

    # Try opening the file again
    res = c.open_file(t.word(), path, access=access, deny=deny,
                      set_recall=True,
                      recall_funct=funct, recall_return=response)
    check(res)
    fh, stateid = c.confirm(t.word(), res)
    deleg_info = res.resarray[-2].switch.switch.delegation
    if deleg_info.delegation_type != deleg:
        t.pass_warn("Could not get %s" % name)
    return deleg_info, fh, stateid

def _read_deleg(t, env, funct=None, response=NFS4_OK):
    """Get and recall a read delegation

    The cb_server will first call funct, then respond with response
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    _get_deleg(t, c, c.homedir + [t.word()], funct, response)
    _cause_recall(t, env)
    _verify_cb_occurred(t, c, count)

def _write_deleg(t, env, funct=None, response=NFS4_OK):
    """Get and recall a read delegation

    The cb_server will first call funct, then respond with response
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    _get_deleg(t, c, c.homedir + [t.word()], funct, response, write=True)
    _cause_recall(t, env)
    _verify_cb_occurred(t, c, count)

####################################################

@ported40
def testReadDeleg2(t, env):
    """DELEGATION test

    Get read delegation, then have conflicting open recall it.
    Have callback server return OK, but client never sends DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG2-40
    """
    _read_deleg(t, env)

@ported40
def testReadDeleg3b(t, env):
    """DELEGATION test

    Get read delegation, then have conflicting open recall it.
    Have callback server return error.

    FLAGS: delegations ported40
    CODE: DELEG3b
    """
    _read_deleg(t, env, None, NFS4ERR_SERVERFAULT)

@ported40
def testReadDeleg3c(t, env):
    """DELEGATION test

    Get read delegation, then have conflicting open recall it.
    Have callback server return error.

    FLAGS: delegations ported40
    CODE: DELEG3c
    """
    _read_deleg(t, env, None, NFS4ERR_BADXDR)

@ported40
def testReadDeleg3d(t, env):
    """DELEGATION test

    Get read delegation, then have conflicting open recall it.
    Have callback server return error.

    FLAGS: delegations ported40
    CODE: DELEG3d
    """
    _read_deleg(t, env, None, NFS4ERR_BAD_STATEID)

@ported40
def testReadDeleg3e(t, env):
    """DELEGATION test

    Get read delegation, then have conflicting open recall it.
    Have callback server return error.

    FLAGS: delegations ported40
    CODE: DELEG3e
    """
    _read_deleg(t, env, None, NFS4ERR_BADHANDLE)

@ported40
def testCloseDeleg(t, env, funct=_recall, response=NFS4_OK):
    """Get a read delegation, close the file, then recall

    Get read delegation, close the file, then have conflicting open recall it.
    Respond properly and send DELEGRETURN.

    (The cb_server will first call funct, then respond with response)

    FLAGS: delegations ported40
    CODE: DELEG4-40
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)

    deleg_info, fh, stateid = _get_deleg(t, c, c.homedir + [t.word()],
                                         funct, response)
    res = c.close_file(t.word(), fh, stateid)
    check(res, msg="Closing a file with a delegation held")
    _cause_recall(t, env)
    _verify_cb_occurred(t, c, count)

@ported40
def testManyReaddeleg(t, env, funct=_recall, response=NFS4_OK):
    """Width test - recall many read delegations at once

    Get many read delegation, then have conflicting open recall them.
    Respond properly and send DELEGRETURN for each.

    (The cb_server will first call funct, then respond with response)

    FLAGS: delegations ported40
    CODE: DELEG5-40
    """
    # XXX needs to use _get_deleg
    count = 100 # Number of read delegations to grab
    c = env.c1
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    cbids = []
    fh, stateid = c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                                   deny=OPEN4_SHARE_DENY_NONE,
                                   attrs={FATTR4_MODE: 0o666})
    for i in range(count):
        c.init_connection(b'pynfs%i_%s_%i' % (os.getpid(), t.word(), i), cb_ident=0)
        fh, stateid = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                                     deny=OPEN4_SHARE_DENY_NONE)

        # Get a read delegation
        res = c.open_file(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                          deny=OPEN4_SHARE_DENY_NONE,
                          set_recall=True,
                          recall_funct=funct, recall_return=response)
        fh, stateid = c.confirm(t.word(), res)
        deleg_info = res.resarray[-2].switch.switch.delegation
        if deleg_info.delegation_type == OPEN_DELEGATE_READ:
            cbids.append(c.cbid)
    if not cbids:
        t.pass_warn("Could not get any read delegations")
    print("Got %i out of %i read delegations" % (len(cbids), count))
    # Cause them to be recalled
    fh2, stateid2 = _cause_recall(t, env)
    miss_count = 0
    for id in cbids:
        res = c.cb_server.get_recall_res(id)
        if res is None:
            miss_count += 1
        else:
            check(res, msg="DELEGRETURN for cb_id=%i" % id)
    if miss_count:
        t.pass_warn("Recall never occurred for %i of %i read delegations" %
                    (miss_count, len(cbids)))

@ported40
def testIgnoreDeleg(t, env, funct=_recall, response=NFS4_OK):
    """Get a read delegation, and ignore it, then recall

    Get read delegation, close the file, then do more open/closes/locks.
    Finally have conflicting open recall it.
    Respond properly and send DELEGRETURN.

    (The cb_server will first call funct, then respond with response)

    FLAGS: delegations ported40
    CODE: DELEG7-40
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    path = c.homedir + [t.word()]
    deleg_info, fh, stateid = _get_deleg(t, c, path, funct, response)

    # Close the file
    res = c.close_file(t.word(), fh, stateid)
    check(res, msg="Closing a file with a delegation held")

    # Play with file some more
    fh, stateid = c.open_confirm(b"NaughtyOwner", path,
                                 access=OPEN4_SHARE_ACCESS_READ,
                                 deny=OPEN4_SHARE_DENY_NONE)
    res = c.lock_file(b"NaughtyOwner", fh, stateid, type=READ_LT)
    check(res)
    fh2, stateid2 = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res = c.unlock_file(1, fh, res.lockid)
    check(res)

    # Cause it to be recalled
    _cause_recall(t, env)
    _verify_cb_occurred(t, c, count)


@ported40
def testDelegShare(t, env, funct=_recall, response=NFS4_OK):
    """Get a read delegation with share_deny_write, then try to recall

    Get read delegation with share_deny_write, then see if a conflicting
    write open recalls the delegation (it shouldn't).

    FLAGS: delegations ported40
    CODE: DELEG8-40
    """
    c = env.c1
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    _get_deleg(t, c, c.homedir + [t.word()], funct, response,
               deny=OPEN4_SHARE_DENY_WRITE)

    # Try conflicting write open
    sleeptime = 5
    while 1:
        # need lock around this to prevent _recall from
        # calling c.unpacker.reset while open is still unpacking
        _lock.acquire()
        res = c.open_file(b'newowner', c.homedir + [t.word()],
                          access=OPEN4_SHARE_ACCESS_WRITE)
        _lock.release()
        if res.status in  [NFS4_OK, NFS4ERR_SHARE_DENIED]: break
        check(res, [NFS4_OK, NFS4ERR_DELAY, NFS4ERR_SHARE_DENIED],
                  "Open which causes recall")
        env.sleep(sleeptime, 'Got NFS4ERR_DELAY on open')
        sleeptime += 5
        if sleeptime > 20:
            sleeptime = 20
    check(res, NFS4ERR_SHARE_DENIED)

    # Verify cb did NOT occur
    if funct is not None:
        res = c.cb_server.get_recall_res(c.cbid)
        if res is not None:
            t.fail("Recall for callback_ident=%i occurred" % c.cbid)

###################################

@ported40
def testWriteDeleg2(t, env):
    """DELEGATION test

    Get write delegation, then have conflicting open recall it.
    Have callback server return OK, but client never sends DELEGRETURN.

    FLAGS: writedelegations ported40
    CODE: DELEG12
    """
    _write_deleg(t, env)

@ported40
def testWriteDeleg3b(t, env):
    """DELEGATION test

    Get write delegation, then have conflicting open recall it.
    Have callback server return error.

    FLAGS: writedelegations ported40
    CODE: DELEG13b
    """
    _write_deleg(t, env, None, NFS4ERR_SERVERFAULT)

@ported40
def testWriteDeleg3c(t, env):
    """DELEGATION test

    Get write delegation, then have conflicting open recall it.
    Have callback server return error.

    FLAGS: writedelegations ported40
    CODE: DELEG13c
    """
    _write_deleg(t, env, None, NFS4ERR_BADXDR)

@ported40
def testWriteDeleg3d(t, env):
    """DELEGATION test

    Get write delegation, then have conflicting open recall it.
    Have callback server return error.

    FLAGS: writedelegations ported40
    CODE: DELEG13d
    """
    _write_deleg(t, env, None, NFS4ERR_BAD_STATEID)

@ported40
def testWriteDeleg3e(t, env):
    """DELEGATION test

    Get write delegation, then have conflicting open recall it.
    Have callback server return error.

    FLAGS: writedelegations ported40
    CODE: DELEG13e
    """
    _write_deleg(t, env, None, NFS4ERR_BADHANDLE)

@ported40
def testClaimCur(t, env):
    """DELEGATION test

    Get read delegation, then have it recalled.  In the process
    of returning, send some OPENs with CLAIM_DELEGATE_CUR

    FLAGS: delegations ported40
    CODE: DELEG14
    """
    c = env.c1
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)

    deleg_info, fh, stateid = _get_deleg(t, c, c.homedir + [t.word()],
                                         None, NFS4_OK)

    # Cause it to be recalled, and wait for cb_recall to finish
    # FRED - this is problematic if server doesn't reply until
    # it gets the DELEGRETURN
    c2 = env.c2
    c2.init_connection()
    res = c2.open_file(b'newowner', c.homedir + [t.word()],
                      access=OPEN4_SHARE_ACCESS_WRITE,
                      deny=OPEN4_SHARE_DENY_NONE)
    check(res, [NFS4_OK, NFS4ERR_DELAY], "Open which causes recall")
    env.sleep(2, "Waiting for recall")

    # Now send some opens
    path = c.homedir + [t.word()]
    res = c.open_file(b'owner1', path, access=OPEN4_SHARE_ACCESS_READ,
                            claim_type=CLAIM_DELEGATE_CUR,
                            deleg_stateid=deleg_info.read.stateid)
    check(res)
    ops = c.use_obj(path) + [op.delegreturn(deleg_info.read.stateid)]
    res = c.compound(ops)
    check(res)

def _retry_conflicting_op(env, c, op, opname):
    while 1:
        _lock.acquire()
        res = c.compound(op)
        _lock.release()
        if res.status == NFS4_OK: break
        check(res, [NFS4_OK, NFS4ERR_DELAY],
                            "%s which causes recall" % opname)
        env.sleep(1, 'Got NFS4ERR_DELAY on %s' % opname)

@ported40
def testRemove(t, env):
    """DELEGATION test

    Get read delegation, then ensure REMOVE recalls it.
    Respond properly and send DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG15a
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    _get_deleg(t, c, c.homedir + [t.word()], _recall, NFS4_OK)
    # NFSv4.1: the server knows from the session which client sends the
    # REMOVE, and only the delegations of other clients conflict with
    # it (RFC 8881 sections 10.2 and 18.26.4), so send the REMOVE with
    # a new client ID.
    cbid = c.cbid
    c.init_connection()
    ops = c.use_obj(c.homedir) + [op.remove(t.word())]
    _retry_conflicting_op(env, c, ops, "remove")
    _verify_cb_occurred(t, c, count, cbid)

@ported40
def testLink(t, env):
    """DELEGATION test

    Get read delegation, then ensure LINK recalls it.
    Respond properly and send DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG15b
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    _get_deleg(t, c, c.homedir + [t.word()], _recall, NFS4_OK)
    # NFSv4.1: only "other clients" have to have their delegations
    # recalled by a LINK (RFC 8881 section 18.9.4), so send the LINK
    # with a new client ID.
    cbid = c.cbid
    c.init_connection()
    ops = c.use_obj(c.homedir + [t.word()]) + [op.savefh()];
    ops += c.use_obj(c.homedir) + [op.link(t.word() + b'.link')];
    _retry_conflicting_op(env, c, ops, "link")
    _verify_cb_occurred(t, c, count, cbid)

@ported40
def testRename(t, env):
    """DELEGATION test

    Get read delegation, then ensure RENAME recalls it.
    Respond properly and send DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG15c
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    _get_deleg(t, c, c.homedir + [t.word()], _recall, NFS4_OK)
    # NFSv4.1: a RENAME recalls delegations "held by clients other than
    # the one doing the RENAME" (RFC 8881 section 18.26.4), so send the
    # RENAME with a new client ID.
    cbid = c.cbid
    c.init_connection()
    ops = c.use_obj(c.homedir) + [op.savefh()];
    ops += c.use_obj(c.homedir) + [op.rename(t.word(), t.word() + b'.rename')]
    _retry_conflicting_op(env, c, ops, "rename")
    _verify_cb_occurred(t, c, count, cbid)

@ported40
def testRenameOver(t, env):
    """DELEGATION test

    Get read delegation, then ensure RENAME of other file over it recalls it.
    Respond properly and send DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG15d
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    res = c.create_file(t.word(), c.homedir + [t.word()])
    check(res)
    _get_deleg(t, c, c.homedir + [t.word() + b'.rename'], _recall, NFS4_OK)
    # NFSv4.1: a RENAME recalls delegations "held by clients other than
    # the one doing the RENAME" (RFC 8881 section 18.26.4), so send the
    # RENAME with a new client ID.
    cbid = c.cbid
    c.init_connection()
    ops = c.use_obj(c.homedir) + [op.savefh()];
    ops += c.use_obj(c.homedir) + [op.rename(t.word(), t.word() + b'.rename')]
    _retry_conflicting_op(env, c, ops, "rename")
    _verify_cb_occurred(t, c, count, cbid)

def _listToPath(components):
    return b'/'+b'/'.join(components)

@ported40
def testServerRemove(t, env):
    """DELEGATION test

    Get read delegation, then ensure removing the file on the server
    recalls it.  Respond properly and send DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG16
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    _get_deleg(t, c, c.homedir + [t.word()], _recall, NFS4_OK)
    env.serverhelper(b"unlink " + _listToPath(c.homedir + [t.word()]))
    _verify_cb_occurred(t, c, count)

@ported40
def testServerRenameSource(t, env):
    """DELEGATION test

    Get read delegation, then ensure renaming the file on the server
    recalls it.  Respond properly and send DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG17
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    _get_deleg(t, c, c.homedir + [t.word()], _recall, NFS4_OK)
    env.serverhelper(b"rename " + _listToPath(c.homedir + [t.word()]) + b" "
                               + _listToPath(c.homedir + [t.word() + b"-2"]))
    _verify_cb_occurred(t, c, count)


@ported40
def testServerRenameTarget(t, env):
    """DELEGATION test

    Get read delegation, then ensure renaming over the file on the server
    recalls it.  Respond properly and send DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG18
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    c.create_confirm(t.word(), path=c.homedir + [t.word() + b'-2'])
    _get_deleg(t, c, c.homedir + [t.word()], _recall, NFS4_OK)
    env.serverhelper(b"rename " + _listToPath(c.homedir + [t.word() + b"-2"])
                                + b" "
                                + _listToPath(c.homedir + [t.word()]))
    _verify_cb_occurred(t, c, count)

@ported40
def testServerLink(t, env):
    """DELEGATION test

    Get read delegation, then ensure adding a link to the file on the server
    recalls it.  Respond properly and send DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG19
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    c.create_confirm(t.word(), path=c.homedir + [t.word() + b'-2'])
    _get_deleg(t, c, c.homedir + [t.word()], _recall, NFS4_OK)
    env.serverhelper(b"link " + _listToPath(c.homedir + [t.word()]) + b" "
                               + _listToPath(c.homedir + [t.word() + b"-link"]))
    _verify_cb_occurred(t, c, count)

@ported40
def testServerChmod(t, env):
    """DELEGATION test

    Get read delegation, then ensure changing mode bits on the server
    recalls it.  Respond properly and send DELEGRETURN.

    FLAGS: delegations ported40
    CODE: DELEG20
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    c.create_confirm(t.word(), path=c.homedir + [t.word() + b'-2'])
    _get_deleg(t, c, c.homedir + [t.word()], _recall, NFS4_OK)
    env.serverhelper(b"chmod 0777 " + _listToPath(c.homedir + [t.word()]))
    _verify_cb_occurred(t, c, count)

@ported40
def testServerSelfConflict(t, env):
    """DELEGATION test

    Get a read delegation, then do a write open from the same client.
    It should not conflict with the read delegation.

    FLAGS: delegations ported40
    CODE: DELEG21
    """
    c = env.c1
    count = c.cb_server.opcounts[OP_CB_RECALL]
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    deleg_info, fh, stateid = _get_deleg(t, c, c.homedir + [t.word()], None, NFS4_OK)

    sleeptime = 1
    while 1:
        # need lock around this to prevent _recall from
        # calling c.unpacker.reset while open is still unpacking
        _lock.acquire()
        res = c.open_file(b'newowner', c.homedir + [t.word()],
                          access=OPEN4_SHARE_ACCESS_WRITE,
                          deny=OPEN4_SHARE_DENY_NONE)
        _lock.release()
        if res.status == NFS4_OK: break
        check(res, [NFS4_OK, NFS4ERR_DELAY], "Open which causes recall")
        env.sleep(sleeptime, 'Got NFS4ERR_DELAY on open')
    c.confirm(b'newowner', res)
    res = c.compound([op.putfh(fh), op.delegreturn(deleg_info.read.stateid)])
    check(res)
    res = c.close_file(t.word(), fh, stateid)
    check(res)
    newcount = c.cb_server.opcounts[OP_CB_RECALL]
    # Same as the 4.0 original.  pynfs takes the strictest reading here.
    # RFC 8881 section 10.4 asks for a recall when another client sends a
    # conflicting OPEN, and section 10.2 lets the server recall a
    # delegation whenever it wants.  Neither says a recall for the
    # holder's own OPEN is wrong.
    if newcount > count:
        t.fail("Unnecessary delegation recall")

@ported40
def testServerSelfConflict2(t,env):
    """DELEGATION test

    Test that we can still get a delegation even when we have the
    file open for write from the same client.

    FLAGS: delegations ported40
    CODE: DELEG22
    """
    c = env.c1
    c.init_connection(b'pynfs%i_%s' % (os.getpid(), t.word()), cb_ident=0)
    time.sleep(0.5)
    res = c.create_file(t.word(), c.homedir+[t.word()],
                        access = OPEN4_SHARE_ACCESS_BOTH,
                        deny = OPEN4_SHARE_DENY_NONE)
    check(res)
    fh, stateid = c.confirm(t.word(), res)
    deleg_info = res.resarray[-2].switch.switch.delegation
    if deleg_info.delegation_type != OPEN_DELEGATE_NONE:
        return
    res = c.open_file(t.word(), c.homedir+[t.word()],
                        access=OPEN4_SHARE_ACCESS_BOTH,
                        deny = OPEN4_SHARE_DENY_NONE)
    check(res)
    fh, stateid = c.confirm(t.word(), res)
    deleg_info = res.resarray[-2].switch.switch.delegation
    # Same as the 4.0 original, which also fails here.  pynfs takes the
    # strictest reading.  RFC 8881 section 18.16.3 lets the server decide
    # whether to grant a delegation, so a refusal is not an error.  The
    # 4.0 helpers (_get_deleg and DELEG5) use pass_warn for this case.
    if deleg_info.delegation_type == OPEN_DELEGATE_NONE:
        t.fail("Could not get delegation")
