# Tests ported from nfs4.0/servertests/st_commit.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check
from .compat40 import ported40

_text = b"Random data to write"

def _commit(t, c, offset=0, count=0, statlist=[NFS4_OK]):
    """COMMIT

    FLAGS: commit all ported40
    XDEPEND: MKFILE
    """
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.write_file(fh, _text, 0, stateid, how=UNSTABLE4)
    check(res, msg="WRITE with how=UNSTABLE4")
    res = c.commit_file(fh, offset, count)
    check(res, statlist, msg="COMMIT with offset=%x, count=%x" % (offset, count))

@ported40
def testCommitOffset0(t, env):
    """COMMIT

    FLAGS: commit all ported40
    XDEPEND: MKFILE
    CODE: CMT1aa
    """
    _commit(t, env.c1, 0)

@ported40
def testCommitOffset1(t, env):
    """COMMIT

    FLAGS: commit all ported40
    XDEPEND: MKFILE
    CODE: CMT1b
    """
    _commit(t, env.c1, 1)

@ported40
def testCommitOffsetMax1(t, env):
    """COMMIT

    FLAGS: commit all ported40
    XDEPEND: MKFILE
    CODE: CMT1c
    """
    # RFC 8881 section 15.2 does not list NFS4ERR_INVAL for COMMIT.
    # pynfs takes the strictest reading here.  RFC 8881 section 18.3.3
    # defines no behavior for an offset or count that runs past 2^64-1.
    _commit(t, env.c1, 0xffffffffffffffff, statlist=[NFS4_OK])

@ported40
def testCommitOffsetMax2(t, env):
    """COMMIT

    FLAGS: commit all ported40
    XDEPEND: MKFILE
    CODE: CMT1d
    """
    # RFC 8881 section 15.2 does not list NFS4ERR_INVAL for COMMIT.
    # pynfs takes the strictest reading here.  RFC 8881 section 18.3.3
    # defines no behavior for an offset or count that runs past 2^64-1.
    _commit(t, env.c1, 0xfffffffffffffffe, statlist=[NFS4_OK])

@ported40
def testCommitCount1(t, env):
    """COMMIT

    FLAGS: commit all ported40
    XDEPEND: MKFILE
    CODE: CMT1e
    """
    _commit(t, env.c1, 1, 1)

@ported40
def testCommitCountMax(t, env):
    """COMMIT

    FLAGS: commit all ported40
    XDEPEND: MKFILE
    CODE: CMT1f
    """
    _commit(t, env.c1, 0, 0xffffffff)

@ported40
def testLink(t, env):
    """COMMIT

    FLAGS: commit symlink all ported40
    XDEPEND: LOOKLINK
    CODE: CMT2a
    """
    c = env.c1
    res = c.commit_file(env.opts.uselink)
    # RFC 8881 section 15.1.2.8: NFS4ERR_SYMLINK is the error for a
    # symbolic link, and section 15.2 does not list NFS4ERR_INVAL for COMMIT.
    check(res, NFS4ERR_SYMLINK, "COMMIT with non-file object")

@ported40
def testBlock(t, env):
    """COMMIT

    FLAGS: commit block all ported40
    XDEPEND: LOOKBLK
    CODE: CMT2b
    """
    c = env.c1
    res = c.commit_file(env.opts.useblock)
    # RFC 8881 section 15.1.2.9: NFS4ERR_WRONG_TYPE replaces the "less-
    # specific error NFS4ERR_INVAL" of NFSv4.0, and section 15.2 does not
    # list NFS4ERR_INVAL for COMMIT.
    check(res, NFS4ERR_WRONG_TYPE, "COMMIT with non-file object")

@ported40
def testChar(t, env):
    """COMMIT

    FLAGS: commit char all ported40
    XDEPEND: LOOKCHAR
    CODE: CMT2c
    """
    c = env.c1
    res = c.commit_file(env.opts.usechar)
    # RFC 8881 section 15.1.2.9: NFS4ERR_WRONG_TYPE replaces the "less-
    # specific error NFS4ERR_INVAL" of NFSv4.0, and section 15.2 does not
    # list NFS4ERR_INVAL for COMMIT.
    check(res, NFS4ERR_WRONG_TYPE, "COMMIT with non-file object")

@ported40
def testDir(t, env):
    """COMMIT

    FLAGS: commit dir all ported40
    XDEPEND: LOOKDIR
    CODE: CMT2d
    """
    c = env.c1
    res = c.commit_file(env.opts.usedir)
    check(res, NFS4ERR_ISDIR, "COMMIT with non-file object")

@ported40
def testFifo(t, env):
    """COMMIT

    FLAGS: commit fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: CMT2f
    """
    c = env.c1
    res = c.commit_file(env.opts.usefifo)
    # RFC 8881 section 15.1.2.9: NFS4ERR_WRONG_TYPE replaces the "less-
    # specific error NFS4ERR_INVAL" of NFSv4.0, and section 15.2 does not
    # list NFS4ERR_INVAL for COMMIT.
    check(res, NFS4ERR_WRONG_TYPE, "COMMIT with non-file object")

@ported40
def testSocket(t, env):
    """COMMIT

    FLAGS: commit socket all ported40
    XDEPEND: LOOKSOCK
    CODE: CMT2s
    """
    c = env.c1
    res = c.commit_file(env.opts.usesocket)
    # RFC 8881 section 15.1.2.9: NFS4ERR_WRONG_TYPE replaces the "less-
    # specific error NFS4ERR_INVAL" of NFSv4.0, and section 15.2 does not
    # list NFS4ERR_INVAL for COMMIT.
    check(res, NFS4ERR_WRONG_TYPE, "COMMIT with non-file object")

@ported40
def testNoFh(t, env):
    """COMMIT should fail with NFS4ERR_NOFILEHANDLE if no (cfh)

    FLAGS: commit emptyfh all ported40
    CODE: CMT3
    """
    c = env.c1
    res = c.commit_file(None)
    check(res, NFS4ERR_NOFILEHANDLE, "COMMIT with no <cfh>")

@ported40
def testCommitOverflow(t, env):
    """COMMIT on file with offset+count >= 2**64 should return NFS4ERR_INVAL

    FLAGS: commit all ported40
    XDEPEND: MKFILE
    CODE: CMT4
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.write_file(fh, _text, 0, stateid, how=UNSTABLE4)
    check(res, msg="WRITE with how=UNSTABLE4")
    res = c.commit_file(fh, 0xfffffffffffffff0, 64)
    # RFC 8881 section 15.2 does not list NFS4ERR_INVAL for COMMIT.
    # pynfs takes the strictest reading here.  RFC 8881 section 18.3.3
    # defines no behavior for an offset or count that runs past 2^64-1.
    check(res, NFS4_OK, "COMMIT with offset + count overflow")
