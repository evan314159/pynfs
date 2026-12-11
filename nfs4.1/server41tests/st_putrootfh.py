# Tests ported from nfs4.0/servertests/st_putrootfh.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

@ported40
def testSupported(t, env):
    """Do a simple PUTROOTFH

    FLAGS: putrootfh all ported40
    CODE: ROOT1
    """
    c = env.c1
    ops = [op.putrootfh()]
    res = c.compound(ops)
    check(res)
