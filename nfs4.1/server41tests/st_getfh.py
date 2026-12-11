# Tests ported from nfs4.0/servertests/st_getfh.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

@ported40
def testFile(t, env):
    """GETFH on testtree file

    FLAGS: getfh file all ported40
    XDEPEND: LOOKFILE
    CODE: GF1r
    """
    env.c1.do_getfh(env.opts.usefile)

@ported40
def testDir(t, env):
    """GETFH on testtree dir

    FLAGS: getfh dir all ported40
    XDEPEND: LOOKDIR
    CODE: GF1d
    """
    env.c1.do_getfh(env.opts.usedir)

@ported40
def testLink(t, env):
    """GETFH on testtree symlink

    FLAGS: getfh symlink all ported40
    XDEPEND: LOOKLINK
    CODE: GF1a
    """
    env.c1.do_getfh(env.opts.uselink)

@ported40
def testSocket(t, env):
    """GETFH on testtree socket

    FLAGS: getfh socket all ported40
    XDEPEND: LOOKSOCK
    CODE: GF1s
    """
    env.c1.do_getfh(env.opts.usesocket)

@ported40
def testFifo(t, env):
    """GETFH on testtree fifo

    FLAGS: getfh fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: GF1f
    """
    env.c1.do_getfh(env.opts.usefifo)

@ported40
def testBlock(t, env):
    """GETFH on testtree block device

    FLAGS: getfh block all ported40
    XDEPEND: LOOKBLK
    CODE: GF1b
    """
    env.c1.do_getfh(env.opts.useblock)

@ported40
def testChar(t, env):
    """GETFH on testtree character device

    FLAGS: getfh char all ported40
    XDEPEND: LOOKCHAR
    CODE: GF1c
    """
    env.c1.do_getfh(env.opts.usechar)

@ported40
def testNoFh(t, env):
    """GETFH should fail with NFS4ERR_NOFILEHANDLE if no (cfh)

    FLAGS: getfh emptyfh all ported40
    XDEPEND:
    CODE: GF9
    """
    c = env.c1
    ops = [op.getfh()]
    res = c.compound(ops)
    check(res, NFS4ERR_NOFILEHANDLE, "GETFH with no <cfh>")
