# Tests ported from nfs4.0/servertests/st_opendowngrade.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check, makeStaleId
from .compat40 import ported40

@ported40
def testRegularOpen(t, env):
    """OPENDOWNGRADE on regular file

    FLAGS: opendowngrade all ported40
    XDEPEND: MKFILE
    CODE: OPDG1
    """
    c = env.c1
    c.init_connection()
    c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                     deny=OPEN4_SHARE_DENY_NONE)
    fh, stateid = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                 deny=OPEN4_SHARE_DENY_NONE)
    res = c.downgrade_file(t.word(), fh, stateid, OPEN4_SHARE_ACCESS_READ,
                           deny=OPEN4_SHARE_DENY_NONE)
    check(res, msg="OPENDOWNGRADE on regular file")

@ported40
def testNewState1(t, env):
    """OPENDOWNGRADE to never opened mode should return NFS4ERR_INVAL

    FLAGS: opendowngrade all ported40
    XDEPEND: MKFILE
    CODE: OPDG2
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_NONE)
    # pynfs takes the strictest reading.  RFC 8881 section 18.18.3 says
    # the server SHOULD return NFS4ERR_INVAL here, not MUST.
    res = c.downgrade_file(t.word(), fh, stateid, OPEN4_SHARE_ACCESS_READ,
                           deny=OPEN4_SHARE_DENY_NONE)
    check(res, NFS4ERR_INVAL, "OPENDOWNGRADE to never opened mode")

@ported40
def testNewState2(t, env):
    """OPENDOWNGRADE to never opened mode should return NFS4ERR_INVAL

    FLAGS: opendowngrade all ported40
    XDEPEND: MKFILE
    CODE: OPDG3
    """
    c = env.c1
    c.init_connection()
    c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_WRITE,
                     deny=OPEN4_SHARE_DENY_NONE)
    fh, stateid = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                 deny=OPEN4_SHARE_DENY_NONE)
    # pynfs takes the strictest reading.  RFC 8881 section 18.18.3 says
    # the server SHOULD return NFS4ERR_INVAL here, not MUST.
    res = c.downgrade_file(t.word(), fh, stateid, OPEN4_SHARE_ACCESS_READ,
                           deny=OPEN4_SHARE_DENY_NONE)
    check(res, NFS4ERR_INVAL, "OPENDOWNGRADE to never opened mode")

@ported40
def testBadStateid(t, env):
    """OPENDOWNGRADE with bad stateid should return NFS4ERR_BAD_STATEID

    FLAGS: opendowngrade badid all ported40
    XDEPEND: MKFILE
    CODE: OPDG5
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.downgrade_file(t.word(), fh, env.stateid0)
    check(res, NFS4ERR_BAD_STATEID, "OPENDOWNGRADE with bad stateid")

@ported40
def testStaleStateid(t, env):
    """OPENDOWNGRADE with stale stateid should return NFS4ERR_BAD_STATEID

    FLAGS: opendowngrade staleid all ported40
    XDEPEND: MKFILE
    CODE: OPDG6
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    # makeStaleId assumes the server puts a boot epoch in the first four
    # bytes of the stateid other field.  The staleid flag pins this.
    res = c.downgrade_file(t.word(), fh, makeStaleId(stateid))
    # RFC 8881 section 15.1.16.5: NFS4ERR_STALE_STATEID "is moot in
    # NFSv4.1", and section 15.2 does not list it for OPEN_DOWNGRADE.  A
    # stateid that designates no state gets NFS4ERR_BAD_STATEID (section
    # 8.2.4).
    check(res, NFS4ERR_BAD_STATEID, "OPENDOWNGRADE with stale stateid")

@ported40
def testOldStateid(t, env):
    """OPENDOWNGRADE with old stateid should return NFS4ERR_OLD_STATEID

    FLAGS: opendowngrade oldid all ported40
    XDEPEND: MKFILE
    CODE: OPDG7
    """
    c = env.c1
    c.init_connection()
    res = c.create_file(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                        deny=OPEN4_SHARE_DENY_NONE)
    check(res, msg="Creating file %s" % t.word())
    oldstateid = res.resarray[-2].switch.switch.stateid
    fh, stateid = c.confirm(t.word(), res)
    # NFSv4.1 has no OPEN_CONFIRM to advance the seqid.  An OPEN upgrade
    # does: "the server is required to increment the "seqid" field by one
    # whenever it returns a stateid for the same state-owner/file/type
    # combination and there is some change in the set of locks" (RFC 8881
    # section 8.2.2).
    fh, stateid = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                 deny=OPEN4_SHARE_DENY_NONE)
    res = c.downgrade_file(t.word(), fh, oldstateid,
                           deny=OPEN4_SHARE_DENY_NONE)
    # pynfs takes the strictest reading.  RFC 8881 section 8.2.4 only
    # describes a validation procedure that "could be used", and it
    # returns NFS4ERR_OLD_STATEID for a lower seqid.
    check(res, NFS4ERR_OLD_STATEID, "OPENDOWNGRADE with old stateid")

@ported40
def testNoFh(t, env):
    """OPENDOWNGRADE with no (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: opendowngrade emptyfh all ported40
    XDEPEND: MKFILE
    CODE: OPDG8
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.downgrade_file(t.word(), None, stateid)
    check(res, NFS4ERR_NOFILEHANDLE, "OPENDOWNGRADE with no <cfh>")

# Not ported: OPDG4 (bad seqid).  In NFSv4.1 the OPEN_DOWNGRADE "seqid
# argument is not used in NFSv4.1, MAY be any value, and MUST be ignored
# by the server" (RFC 8881 section 18.18.3).

# NOTE: retired test codes, please do not reuse:
# OPDG9a
# OPDG9b
# OPDG9c
# OPDG9d
# OPDG9f
# OPDG9s

class open_sequence:
    def __init__(self, client, owner):
        self.client = client
        self.owner = owner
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
                    type=type)
        check(res)

@ported40
def testOpenDowngradeSequence(t, env):
    """test complex upgrade/downgrade sequence

    FLAGS: opendowngrade all ported40
    XDEPEND: MKFILE
    CODE:OPDG10
    """
    c = env.c1
    c.init_connection()
    os = open_sequence(c, t.word())
    os.open(     OPEN4_SHARE_ACCESS_READ)
    os.open(     OPEN4_SHARE_ACCESS_WRITE)
    os.downgrade(OPEN4_SHARE_ACCESS_READ)
    os.open(     OPEN4_SHARE_ACCESS_WRITE)
    os.downgrade(OPEN4_SHARE_ACCESS_READ)
    os.open(     OPEN4_SHARE_ACCESS_WRITE)
    os.downgrade(OPEN4_SHARE_ACCESS_WRITE)
    os.open(     OPEN4_SHARE_ACCESS_READ)
    os.close()

@ported40
def testOpenDowngradeLock(t, env):
    """Try open, lock, open, downgrade, close

    FLAGS: opendowngrade all lock ported40
    CODE: OPDG11
    """
    c= env.c1
    c.init_connection()
    os = open_sequence(c, t.word())
    os.open(OPEN4_SHARE_ACCESS_BOTH)
    os.lock(READ_LT)
    os.open(OPEN4_SHARE_ACCESS_READ)
    os.downgrade(OPEN4_SHARE_ACCESS_READ)
    os.close()
