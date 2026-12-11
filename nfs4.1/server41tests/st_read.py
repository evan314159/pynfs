# Tests ported from nfs4.0/servertests/st_read.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check, makeBadID, makeBadIDganesha, makeStaleId
from rpc.security import AuthSys
import nfs_ops
op = nfs_ops.NFS4ops()
from .compat40 import ported40

def _compare(t, res, expect, eof=True):
    def shorten(str):
        if len(str)<64:
            return repr(str)
        else:
            return "%s..." % repr(str[0:64])
    count = len(res.data)
    if res.data != expect[:count]:
        t.fail("READ returned '%s', expected '%s'" % (res.data, expect))
    if count < len(expect):
        if res.eof:
             t.fail("READ returned EOF after getting %s, expected %s" %
                   (shorten(res.data), shorten(expect)))
        else:
             t.pass_warn("READ returned %i characters, expected %i" %
                        (count, len(expect)))
    if res.eof != eof:
        if eof:
            t.fail("READ to file end returned without EOF set")
        else:
            t.fail("READ unexpectedly returned EOF")

##########################################

@ported40
def testSimpleRead(t, env):
    """READ from regular file with stateid=zeros

    FLAGS: read all ported40
    XDEPEND: LOOKFILE
    CODE: RD1
    """
    c = env.c1
    res = c.read_file(env.opts.usefile)
    check(res, msg="Reading file /%s" % b'/'.join(env.opts.usefile))
    _compare(t, res, env.filedata, True)

@ported40
def testStateidOnes(t, env):
    """READ with offset=2, count=2, stateid=ones

    FLAGS: read all ported40
    XDEPEND: LOOKFILE
    CODE: RD2
    """
    c = env.c1
    res = c.read_file(env.opts.usefile, 2, 2, env.stateid1)
    check(res, msg="Reading file /%s" % b'/'.join(env.opts.usefile))
    _compare(t, res, env.filedata[2:4], False)

@ported40
def testWithOpen(t, env):
    """READ with offset=5, count=1000, stateid from OPEN

    FLAGS: read all ported40
    XDEPEND: LOOKFILE
    CODE: RD3
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.open_confirm(t.word(), env.opts.usefile)
    res = c.read_file(fh, 5, 1000, stateid)
    check(res, msg="Reading file /%s" % b'/'.join(env.opts.usefile))
    _compare(t, res, env.filedata[5:1005], True)

@ported40
def testLargeCount(t, env):
    """READ a large dataset

    FLAGS: ganesha ported40
    XDEPEND: MKFILE
    CODE: RD4
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(), attrs={FATTR4_SIZE: 10000000,
                                                  FATTR4_MODE: 0o644})
    res = c.read_file(fh, 0, 9000000, stateid)
    check(res, msg="Reading file %s" % t.word())
    _compare(t, res, b'\x00'*9000000, False)

@ported40
def testLargeOffset(t, env):
    """READ with offset outside file

    FLAGS: read all ported40
    XDEPEND: LOOKFILE
    CODE: RD5
    """
    c = env.c1
    res = c.read_file(env.opts.usefile, 1000, 10)
    check(res, msg="Reading file /%s" % b'/'.join(env.opts.usefile))
    _compare(t, res, b'', True)

@ported40
def testVeryLargeOffset(t, env):
    """READ with offset far outside file

    FLAGS: read all ported40
    XDEPEND: LOOKFILE
    CODE: RD5a
    """
    c = env.c1
    res = c.read_file(env.opts.usefile, 0x7ffffffffffffffc, 10)
    check(res, msg="Reading file /%s" % b'/'.join(env.opts.usefile))
    _compare(t, res, b'', True)

@ported40
def testZeroCount(t, env):
    """READ with count=0

    FLAGS: read all ported40
    XDEPEND: LOOKFILE
    CODE: RD6
    """
    c = env.c1
    res = c.read_file(env.opts.usefile, 5, 0)
    check(res, msg="Reading file /%s" % b'/'.join(env.opts.usefile))
    _compare(t, res, b'', False)

@ported40
def testDir(t, env):
    """READ with non-file objects

    FLAGS: read dir all ported40
    XDEPEND: LOOKDIR
    CODE: RD7d
    """
    c = env.c1
    res = c.read_file(env.opts.usedir)
    check(res, NFS4ERR_ISDIR, "Read of a directory")

@ported40
def testLink(t, env):
    """READ with non-file objects

    FLAGS: read symlink all ported40
    XDEPEND: LOOKLINK
    CODE: RD7a
    """
    c = env.c1
    res = c.read_file(env.opts.uselink)
    # RFC 8881 section 18.22.3: "If the current filehandle designates a
    # symbolic link, NFS4ERR_SYMLINK is returned."
    check(res, NFS4ERR_SYMLINK, "Read of a non-file object")

@ported40
def testBlock(t, env):
    """READ with non-file objects

    FLAGS: read block all ported40
    XDEPEND: LOOKBLK
    CODE: RD7b
    """
    c = env.c1
    res = c.read_file(env.opts.useblock)
    # RFC 8881 section 18.22.3: "In all other cases, NFS4ERR_WRONG_TYPE is
    # returned."
    check(res, NFS4ERR_WRONG_TYPE, "Read of a non-file object")

@ported40
def testChar(t, env):
    """READ with non-file objects

    FLAGS: read char all ported40
    XDEPEND: LOOKCHAR
    CODE: RD7c
    """
    c = env.c1
    res = c.read_file(env.opts.usechar)
    # RFC 8881 section 18.22.3: "In all other cases, NFS4ERR_WRONG_TYPE is
    # returned."
    check(res, NFS4ERR_WRONG_TYPE, "Read of a non-file object")

@ported40
def testFifo(t, env):
    """READ with non-file objects

    FLAGS: read fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: RD7f
    """
    c = env.c1
    res = c.read_file(env.opts.usefifo)
    # RFC 8881 section 18.22.3: "In all other cases, NFS4ERR_WRONG_TYPE is
    # returned."
    check(res, NFS4ERR_WRONG_TYPE, "Read of a non-file object")

@ported40
def testSocket(t, env):
    """READ with non-file objects

    FLAGS: read socket all ported40
    XDEPEND: LOOKSOCK
    CODE: RD7s
    """
    c = env.c1
    res = c.read_file(env.opts.usesocket)
    # RFC 8881 section 18.22.3: "In all other cases, NFS4ERR_WRONG_TYPE is
    # returned."
    check(res, NFS4ERR_WRONG_TYPE, "Read of a non-file object")

@ported40
def testNoFh(t, env):
    """READ without (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: read emptyfh all ported40
    CODE: RD8
    """
    c = env.c1
    res = c.read_file(None)
    check(res, NFS4ERR_NOFILEHANDLE, "READ with no <cfh>")

# RD9 requires a server specific manipulation of the stateid
#     each server will have it's own implementation, there is
#     no general version.
@ported40
def testBadStateidGanesha(t, env):
    """READ with bad stateid should return NFS4ERR_BAD_STATEID

    FLAGS: ganesha ported40
    XDEPEND: MKFILE
    CODE: RD9g
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.read_file(fh, stateid=makeBadIDganesha(stateid))
    check(res, NFS4ERR_BAD_STATEID, "READ with bad stateid")

@ported40
def testStaleStateid(t, env):
    """READ with stale stateid should return NFS4ERR_BAD_STATEID

    FLAGS: read staleid all ported40
    XDEPEND: MKFILE
    CODE: RD10
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.read_file(fh, stateid=makeStaleId(stateid))
    # makeStaleId edits the server's opaque stateid, which RFC 8881 does not
    # define (section 8.2.4 says only that stateids are opaque to clients).
    # RFC 8881 section 15.1.16.5: NFS4ERR_STALE_STATEID "is moot in
    # NFSv4.1", and section 15.2 does not list it for READ.  A stateid
    # that designates no state gets NFS4ERR_BAD_STATEID (section 8.2.4).
    check(res, NFS4ERR_BAD_STATEID, "READ with stale stateid")

@ported40
def testOldStateid(t, env):
    """READ with old stateid should return NFS4ERR_OLD_STATEID

    FLAGS: read oldid all ported40
    XDEPEND: MKFILE
    CODE: RD11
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
    res = c.read_file(fh, stateid=oldstateid)
    check(res, NFS4ERR_OLD_STATEID, "READ with old stateid")

# It is a bit hackish and assumes auth_sys:
@ported40
def testStolenStateid(t, env):
    """READ with incorrect permissions and somebody else's stateid

    FLAGS: read ported40
    XDEPEND: MKFILE
    CODE: RD12
    """
    c = env.c1
    c.init_connection()
    res = c.create_file(t.word(), attrs={FATTR4_MODE: 0o600})
    fh, stateid = c.confirm(t.word(), res)
    # compat40 clients have no security attribute to swap.  Send the
    # READ with the other credential instead.
    cred = AuthSys().init_cred(uid=3912, gid=2422, name=b"whatever",
                               stamp=0, gids=[])
    ops = c.use_obj(fh) + [op.read(stateid, 0, 2048)]
    res = c.compound(ops, credinfo=cred)
    # The 4.0 original also accepts NFS4ERR_PERM.  RFC 8881 section 15.2
    # does not list it for READ, so only NFS4ERR_ACCESS is accepted here.
    check(res, NFS4ERR_ACCESS, "READ with stolen stateid")

@ported40
def testLargeMultipleRead(t, env):
    """READ a large dataset with multiple reads

    FLAGS: read ported40
    XDEPEND: MKFILE
    CODE: RD13
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(), attrs={FATTR4_SIZE: 10000000,
                                                  FATTR4_MODE: 0o644})

    op_count = 2
    read_size = 384 * 1024

    ops = c.use_obj(fh)
    for _ in range(op_count):
        ops.append(c.read(0, read_size, stateid))

    res = c.compound(ops)
    if res.status != NFS4_OK:
        t.fail("READ failed with %s" % res.status)

    for x in range(op_count):
        res.eof = res.resarray[-1 - x].switch.switch.eof
        res.data = res.resarray[-1 - x].switch.switch.data
        check(res, msg="Reading file %s" % t.word())
        _compare(t, res, b'\x00'*read_size, False)
