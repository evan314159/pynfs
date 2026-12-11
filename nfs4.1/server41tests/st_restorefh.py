# Tests ported from nfs4.0/servertests/st_restorefh.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

def _try_sequence(t, c, path):
    """Try saving path, looking elsewhere, then restoring path"""
    ops = c.use_obj(path) + [op.getfh(), op.savefh()]
    ops += [op.putrootfh()]
    ops += [op.restorefh(), op.getfh()]
    res = c.compound(ops)
    check(res)

    fh1 = res.resarray[-5].switch.switch.object
    fh2 = res.resarray[-1].switch.switch.object
    if fh1 != fh2:
        t.fail("restored FH does not match saved FH")

@ported40
def testValidFile(t, env):
    """RESTOREFH simple save and restore

    FLAGS: savefh restorefh file all ported40
    XDEPEND: LOOKFILE
    CODE: SVFH2r
    """
    _try_sequence(t, env.c1, env.opts.usefile)

@ported40
def testValidDir(t, env):
    """RESTOREFH simple save and restore

    FLAGS: savefh restorefh dir all ported40
    XDEPEND: LOOKDIR
    CODE: SVFH2d
    """
    _try_sequence(t, env.c1, env.opts.usedir)

@ported40
def testValidFifo(t, env):
    """RESTOREFH simple save and restore

    FLAGS: savefh restorefh fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: SVFH2f
    """
    _try_sequence(t, env.c1, env.opts.usefifo)

@ported40
def testValidLink(t, env):
    """RESTOREFH simple save and restore

    FLAGS: savefh restorefh symlink all ported40
    XDEPEND: LOOKLINK
    CODE: SVFH2a
    """
    _try_sequence(t, env.c1, env.opts.uselink)

@ported40
def testValidBlock(t, env):
    """RESTOREFH simple save and restore

    FLAGS: savefh restorefh block all ported40
    XDEPEND: LOOKBLK
    CODE: SVFH2b
    """
    _try_sequence(t, env.c1, env.opts.useblock)

@ported40
def testValidChar(t, env):
    """RESTOREFH simple save and restore

    FLAGS: savefh restorefh char all ported40
    XDEPEND: LOOKCHAR
    CODE: SVFH2c
    """
    _try_sequence(t, env.c1, env.opts.usechar)

@ported40
def testValidSocket(t, env):
    """RESTOREFH simple save and restore

    FLAGS: savefh restorefh socket all ported40
    XDEPEND: LOOKSOCK
    CODE: SVFH2s
    """
    _try_sequence(t, env.c1, env.opts.usesocket)

@ported40
def testNoFh1(t, env):
    """RESTOREFH without (sfh) or (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: restorefh emptyfh all ported40
    CODE: RSFH1
    """
    c = env.c1
    res = c.compound([op.restorefh()])
    # RFC 8881 section 18.27.3: "If there is no saved filehandle, then the
    # server will return the error NFS4ERR_NOFILEHANDLE."  Section
    # 15.1.16.4: NFS4ERR_RESTOREFH "has been superseded by
    # NFS4ERR_NOFILEHANDLE".
    check(res, NFS4ERR_NOFILEHANDLE, "RESTOREFH with no <cfh>")

@ported40
def testNoFh2(t, env):
    """RESTOREFH without (sfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: restorefh emptyfh all ported40
    CODE: RSFH2
    """
    c = env.c1
    res = c.compound([op.putrootfh(), op.restorefh()])
    # RFC 8881 section 18.27.3, as in RSFH1
    check(res, NFS4ERR_NOFILEHANDLE, "RESTOREFH with no <sfh>")
