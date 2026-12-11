# Tests ported from nfs4.0/servertests/st_readlink.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

def _check_wrong_type(res):
    # RFC 8881 section 18.24.4: "The server should return the error
    # NFS4ERR_WRONG_TYPE if the object is not of type NF4LNK."  Section
    # 15.1.2.9 notes that NFSv4.0 returned the less specific
    # NFS4ERR_INVAL, which is still in READLINK's list of valid errors
    # (section 15.2), so NFS4ERR_INVAL warns.
    check(res, NFS4ERR_WRONG_TYPE, "READLINK on non-symlink objects",
          warnlist=[NFS4ERR_INVAL])

@ported40
def testReadlink(t, env):
    """READLINK on link

    FLAGS: readlink symlink all ported40
    XDEPEND: LOOKLINK
    CODE: RDLK1
    """
    c = env.c1
    res = c.compound(c.use_obj(env.opts.uselink) + [op.readlink()])
    check(res)
    data = res.resarray[-1].switch.switch.link
    if data != env.linkdata:
        t.fail("link data was '%s', expected '%s'" % (data, env.linkdata))

@ported40
def testFile(t, env):
    """READLINK on non-symlink objects should return NFS4ERR_WRONG_TYPE

    FLAGS: readlink file all ported40
    XDEPEND: LOOKFILE
    CODE: RDLK2r
    """
    c = env.c1
    res = c.compound(c.use_obj(env.opts.usefile) + [op.readlink()])
    _check_wrong_type(res)

@ported40
def testBlock(t, env):
    """READLINK on non-symlink objects should return NFS4ERR_WRONG_TYPE

    FLAGS: readlink block all ported40
    XDEPEND: LOOKBLK
    CODE: RDLK2b
    """
    c = env.c1
    res = c.compound(c.use_obj(env.opts.useblock) + [op.readlink()])
    _check_wrong_type(res)

@ported40
def testChar(t, env):
    """READLINK on non-symlink objects should return NFS4ERR_WRONG_TYPE

    FLAGS: readlink char all ported40
    XDEPEND: LOOKCHAR
    CODE: RDLK2c
    """
    c = env.c1
    res = c.compound(c.use_obj(env.opts.usechar) + [op.readlink()])
    _check_wrong_type(res)

@ported40
def testDir(t, env):
    """READLINK on non-symlink objects should return NFS4ERR_WRONG_TYPE

    FLAGS: readlink dir all ported40
    XDEPEND: LOOKDIR
    CODE: RDLK2d
    """
    c = env.c1
    res = c.compound(c.use_obj(env.opts.usedir) + [op.readlink()])
    _check_wrong_type(res)

@ported40
def testFifo(t, env):
    """READLINK on non-symlink objects should return NFS4ERR_WRONG_TYPE

    FLAGS: readlink fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: RDLK2f
    """
    c = env.c1
    res = c.compound(c.use_obj(env.opts.usefifo) + [op.readlink()])
    _check_wrong_type(res)

@ported40
def testSocket(t, env):
    """READLINK on non-symlink objects should return NFS4ERR_WRONG_TYPE

    FLAGS: readlink socket all ported40
    XDEPEND: LOOKSOCK
    CODE: RDLK2s
    """
    c = env.c1
    res = c.compound(c.use_obj(env.opts.usesocket) + [op.readlink()])
    _check_wrong_type(res)

@ported40
def testNoFh(t, env):
    """READLINK without (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: readlink emptyfh all ported40
    CODE: RDLK3
    """
    c = env.c1
    res = c.compound([op.readlink()])
    check(res, NFS4ERR_NOFILEHANDLE, "READLINK with no <cfh>")
#####################################
