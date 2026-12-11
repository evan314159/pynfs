# Tests ported from nfs4.0/servertests/st_close.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check, makeStaleId
from .compat40 import ported40


@ported40
def testCloseCreate(t, env):
    """CLOSE a normal created file

    FLAGS: close all ported40
    XDEPEND: MKFILE
    CODE: CLOSE1
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.close_file(t.word(), fh, stateid)
    check(res, msg="CLOSE a created file")

@ported40
def testCloseOpen(t, env):
    """CLOSE a normal file which was opened without creation

    FLAGS: close all ported40
    XDEPEND: INIT LOOKFILE
    CODE: CLOSE2
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.open_confirm(t.word(), env.opts.usefile)
    res = c.close_file(t.word(), fh, stateid)
    check(res, msg="CLOSE a non-create open")

@ported40
def testBadStateid(t, env):
    """CLOSE should return NFS4ERR_BAD_STATEID if use a bad id

    FLAGS: close badid all ported40
    XDEPEND: MKFILE
    CODE: CLOSE4
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.close_file(t.word(), fh, env.stateid0)
    check(res, NFS4ERR_BAD_STATEID, "CLOSE with a bad stateid")

@ported40
def testOldStateid(t, env):
    """CLOSE with old stateid should return NFS4ERR_OLD_STATEID

    FLAGS: close oldid all ported40
    XDEPEND: MKFILE
    CODE: CLOSE5
    """
    c = env.c1
    c.init_connection()
    res = c.create_file(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                        deny=OPEN4_SHARE_DENY_NONE)
    check(res)
    fh = res.resarray[-1].switch.switch.object
    stateid = res.resarray[-2].switch.switch.stateid
    c.confirm(t.word(), res)
    # NFSv4.1 has no OPEN_CONFIRM to advance the seqid.  An OPEN upgrade
    # does: "the server is required to increment the "seqid" field by one
    # whenever it returns a stateid for the same state-owner/file/type
    # combination and there is some change in the set of locks" (RFC 8881
    # section 8.2.2).
    c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                   deny=OPEN4_SHARE_DENY_NONE)
    res = c.close_file(t.word(), fh, stateid)
    # pynfs takes the strictest reading.  RFC 8881 section 8.2.4 only
    # describes a validation procedure that "could be used", and it
    # returns NFS4ERR_OLD_STATEID for a lower seqid.
    check(res, NFS4ERR_OLD_STATEID, "CLOSE with an old stateid")

@ported40
def testStaleStateid(t, env):
    """CLOSE with stale stateid should return NFS4ERR_BAD_STATEID

    FLAGS: close staleid all ported40
    XDEPEND: MKFILE
    CODE: CLOSE6
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    # makeStaleId assumes the server puts a boot epoch in the first four
    # bytes of the stateid other field.  The staleid flag pins this.
    res = c.close_file(t.word(), fh, makeStaleId(stateid))
    # RFC 8881 section 15.1.16.5: NFS4ERR_STALE_STATEID "is moot in
    # NFSv4.1", and section 15.2 does not list it for CLOSE.  A stateid
    # that designates no state gets NFS4ERR_BAD_STATEID (section 8.2.4).
    check(res, NFS4ERR_BAD_STATEID, "CLOSE with a stale stateid")

@ported40
def testNoCfh(t, env):
    """CLOSE with no (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: close emptyfh all ported40
    XDEPEND: MKFILE
    CODE: CLOSE7
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.close_file(t.word(), None, stateid)
    check(res, NFS4ERR_NOFILEHANDLE, "CLOSE with no <cfh>")

@ported40
def testTimedoutClose1(t, env):
    """CLOSE: Try to close file after timed out

    A revoked stateid gets NFS4ERR_EXPIRED or NFS4ERR_ADMIN_REVOKED
    (RFC 8881 sections 8.4.3 and 8.2.4).

    FLAGS: close timed all ported40
    XDEPEND: MKFILE
    CODE: CLOSE8
    """
    c = env.c1
    c.init_connection()
    sleeptime = c.getLeaseTime() * 2
    fh, stateid = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_WRITE,
                                   attrs={FATTR4_MODE: 0o666})
    env.sleep(sleeptime)
    # Conflicting open should force server to drop state
    c2 = env.c2
    c2.init_connection()
    c2.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_WRITE)
    res = c.close_file(t.word(), fh, stateid)
    # RFC 8881 section 8.4.3: a server that frees the state of an
    # expired client "may choose to invalidate the session and the
    # associated client ID", and the client "will receive an
    # NFS4ERR_BADSESSION error"; otherwise the stateid gets
    # NFS4ERR_EXPIRED.  The 4.0 test accepted only NFS4ERR_EXPIRED.
    # Section 8.2.4 also allows NFS4ERR_ADMIN_REVOKED for revoked state.
    check(res, [NFS4ERR_EXPIRED, NFS4ERR_ADMIN_REVOKED, NFS4ERR_BADSESSION],
          "CLOSE after lease timeout")

@ported40
def testTimedoutClose2(t, env):
    """CLOSE: Try to close file after timed out with locks held

    A revoked stateid gets NFS4ERR_EXPIRED or NFS4ERR_ADMIN_REVOKED
    (RFC 8881 sections 8.4.3 and 8.2.4).

    FLAGS: close timed all ported40
    XDEPEND: MKFILE
    CODE: CLOSE9
    """
    c = env.c1
    c.init_connection()
    sleeptime = c.getLeaseTime() * 2
    fh, stateid = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_WRITE,
                                   attrs={FATTR4_MODE: 0o666})
    res = c.lock_file(t.word(), fh, stateid)
    check(res)
    env.sleep(sleeptime)
    # Conflicting open should force server to drop state
    c2 = env.c2
    c2.init_connection()
    c2.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_WRITE)
    res = c.close_file(t.word(), fh, stateid)
    # RFC 8881 section 8.4.3: a server that frees the state of an
    # expired client "may choose to invalidate the session and the
    # associated client ID", and the client "will receive an
    # NFS4ERR_BADSESSION error"; otherwise the stateid gets
    # NFS4ERR_EXPIRED.  The 4.0 test accepted only NFS4ERR_EXPIRED.
    # Section 8.2.4 also allows NFS4ERR_ADMIN_REVOKED for revoked state.
    check(res, [NFS4ERR_EXPIRED, NFS4ERR_ADMIN_REVOKED, NFS4ERR_BADSESSION],
          "CLOSE after lease timeout with lock held")

# Not ported: CLOSE3 (bad seqid), CLOSE10, CLOSE11 and CLOSE12 (seqid
# replay).  In NFSv4.1 "the server MUST ignore seqid" (RFC 8881 section
# 18.2.3), because "state-owner-based seqids have been replaced by the
# sequence ID in the SEQUENCE operation" (section 8.8).
