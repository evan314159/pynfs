from xdrdef.nfs4_const import *
from .st_verify import _try_mand, _try_type, _try_changed_size, \
    _try_write_only, _try_unsupported, _try_each_attr, _try_acl_differs, \
    _try_acl_same, _op
from .environment import check

# The 4.0 suite has these tests in nfs4.0/servertests/st_nverify.py.  The
# helpers live in st_verify.py; True selects NVERIFY.

def testMandFile(t, env):
    """NVERIFY mandatory attributes against getattr

    FLAGS: nverify file all ported40
    CODE: NVF1r
    """
    _try_mand(t, env, env.opts.usefile, True)

def testMandDir(t, env):
    """NVERIFY mandatory attributes against getattr

    FLAGS: nverify dir all ported40
    CODE: NVF1d
    """
    _try_mand(t, env, env.opts.usedir, True)

def testMandLink(t, env):
    """NVERIFY mandatory attributes against getattr

    FLAGS: nverify symlink all ported40
    CODE: NVF1a
    """
    _try_mand(t, env, env.opts.uselink, True)

def testMandBlock(t, env):
    """NVERIFY mandatory attributes against getattr

    FLAGS: nverify block all ported40
    CODE: NVF1b
    """
    _try_mand(t, env, env.opts.useblock, True)

def testMandChar(t, env):
    """NVERIFY mandatory attributes against getattr

    FLAGS: nverify char all ported40
    CODE: NVF1c
    """
    _try_mand(t, env, env.opts.usechar, True)

def testMandFifo(t, env):
    """NVERIFY mandatory attributes against getattr

    FLAGS: nverify fifo all ported40
    CODE: NVF1f
    """
    _try_mand(t, env, env.opts.usefifo, True)

def testMandSocket(t, env):
    """NVERIFY mandatory attributes against getattr

    FLAGS: nverify socket all ported40
    CODE: NVF1s
    """
    _try_mand(t, env, env.opts.usesocket, True)

def testTypeFile(t, env):
    """NVERIFY type of testtree files

    FLAGS: nverify file all ported40
    CODE: NVF2r
    """
    _try_type(t, env, env.opts.usefile, NF4REG, True)

def testTypeDir(t, env):
    """NVERIFY type of testtree files

    FLAGS: nverify dir all ported40
    CODE: NVF2d
    """
    _try_type(t, env, env.opts.usedir, NF4DIR, True)

def testTypeLink(t, env):
    """NVERIFY type of testtree files

    FLAGS: nverify symlink all ported40
    CODE: NVF2a
    """
    _try_type(t, env, env.opts.uselink, NF4LNK, True)

def testTypeBlock(t, env):
    """NVERIFY type of testtree files

    FLAGS: nverify block all ported40
    CODE: NVF2b
    """
    _try_type(t, env, env.opts.useblock, NF4BLK, True)

def testTypeChar(t, env):
    """NVERIFY type of testtree files

    FLAGS: nverify char all ported40
    CODE: NVF2c
    """
    _try_type(t, env, env.opts.usechar, NF4CHR, True)

def testTypeFifo(t, env):
    """NVERIFY type of testtree files

    FLAGS: nverify fifo all ported40
    CODE: NVF2f
    """
    _try_type(t, env, env.opts.usefifo, NF4FIFO, True)

def testTypeSocket(t, env):
    """NVERIFY type of testtree files

    FLAGS: nverify socket all ported40
    CODE: NVF2s
    """
    _try_type(t, env, env.opts.usesocket, NF4SOCK, True)

def testBadSizeFile(t, env):
    """NVERIFY with bad size of testtree files

    FLAGS: nverify file all ported40
    CODE: NVF3r
    """
    _try_changed_size(t, env, env.opts.usefile, True)

def testBadSizeDir(t, env):
    """NVERIFY with bad size of testtree files

    FLAGS: nverify dir all ported40
    CODE: NVF3d
    """
    _try_changed_size(t, env, env.opts.usedir, True)

def testBadSizeLink(t, env):
    """NVERIFY with bad size of testtree files

    FLAGS: nverify symlink all ported40
    CODE: NVF3a
    """
    _try_changed_size(t, env, env.opts.uselink, True)

def testBadSizeBlock(t, env):
    """NVERIFY with bad size of testtree files

    FLAGS: nverify block all ported40
    CODE: NVF3b
    """
    _try_changed_size(t, env, env.opts.useblock, True)

def testBadSizeChar(t, env):
    """NVERIFY with bad size of testtree files

    FLAGS: nverify char all ported40
    CODE: NVF3c
    """
    _try_changed_size(t, env, env.opts.usechar, True)

def testBadSizeFifo(t, env):
    """NVERIFY with bad size of testtree files

    FLAGS: nverify fifo all ported40
    CODE: NVF3f
    """
    _try_changed_size(t, env, env.opts.usefifo, True)

def testBadSizeSocket(t, env):
    """NVERIFY with bad size of testtree files

    FLAGS: nverify socket all ported40
    CODE: NVF3s
    """
    _try_changed_size(t, env, env.opts.usesocket, True)

def testNoFh(t, env):
    """NVERIFY without (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: nverify emptyfh all ported40
    CODE: NVF4
    """
    sess = env.c1.new_client_session(env.testname(t))
    res = sess.compound([_op(True)({FATTR4_SIZE: 17})])
    check(res, NFS4ERR_NOFILEHANDLE, "NVERIFY with no <cfh>")

def testWriteOnlyFile(t, env):
    """NVERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: nverify file all ported40
    CODE: NVF5r
    """
    _try_write_only(t, env, env.opts.usefile, True)

def testWriteOnlyDir(t, env):
    """NVERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: nverify dir all ported40
    CODE: NVF5d
    """
    _try_write_only(t, env, env.opts.usedir, True)

def testWriteOnlyLink(t, env):
    """NVERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: nverify symlink all ported40
    CODE: NVF5a
    """
    _try_write_only(t, env, env.opts.uselink, True)

def testWriteOnlyBlock(t, env):
    """NVERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: nverify block all ported40
    CODE: NVF5b
    """
    _try_write_only(t, env, env.opts.useblock, True)

def testWriteOnlyChar(t, env):
    """NVERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: nverify char all ported40
    CODE: NVF5c
    """
    _try_write_only(t, env, env.opts.usechar, True)

def testWriteOnlyFifo(t, env):
    """NVERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: nverify fifo all ported40
    CODE: NVF5f
    """
    _try_write_only(t, env, env.opts.usefifo, True)

def testWriteOnlySocket(t, env):
    """NVERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: nverify socket all ported40
    CODE: NVF5s
    """
    _try_write_only(t, env, env.opts.usesocket, True)

def testUnsupportedFile(t, env):
    """NVERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: nverify file all ported40
    CODE: NVF7r
    """
    _try_unsupported(t, env, env.opts.usefile, True)

def testUnsupportedDir(t, env):
    """NVERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: nverify dir all ported40
    CODE: NVF7d
    """
    _try_unsupported(t, env, env.opts.usedir, True)

def testUnsupportedLink(t, env):
    """NVERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: nverify symlink all ported40
    CODE: NVF7a
    """
    _try_unsupported(t, env, env.opts.uselink, True)

def testUnsupportedBlock(t, env):
    """NVERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: nverify block all ported40
    CODE: NVF7b
    """
    _try_unsupported(t, env, env.opts.useblock, True)

def testUnsupportedChar(t, env):
    """NVERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: nverify char all ported40
    CODE: NVF7c
    """
    _try_unsupported(t, env, env.opts.usechar, True)

def testUnsupportedFifo(t, env):
    """NVERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: nverify fifo all ported40
    CODE: NVF7f
    """
    _try_unsupported(t, env, env.opts.usefifo, True)

def testUnsupportedSocket(t, env):
    """NVERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: nverify socket all ported40
    CODE: NVF7s
    """
    _try_unsupported(t, env, env.opts.usesocket, True)

def testEachAttrFile(t, env):
    """NVERIFY each supported attribute with the value GETATTR returned

    Covers attributes outside the REQUIRED set, such as
    suppattr_exclcreat and fs_layout_types, which a server can leave out
    of its comparison.  Attributes that change on their own (free space,
    time_access) are skipped.

    FLAGS: nverify file all
    CODE: NVF8r
    """
    _try_each_attr(t, env, env.opts.usefile, True)

def testEachAttrDir(t, env):
    """NVERIFY each supported attribute with the value GETATTR returned

    FLAGS: nverify dir all
    CODE: NVF8d
    """
    _try_each_attr(t, env, env.opts.usedir, True)

def testAclDiffers(t, env):
    """NVERIFY with an ACL that differs from the file's ACL

    An ACL with one more ACE than the file's ACL does not match.  The
    file's ACL together with a wrong mode does not match either, which
    checks that the attributes after acl are compared too.

    FLAGS: nverify file acl all
    CODE: NVF9
    """
    _try_acl_differs(t, env, env.opts.usefile, True)

def testAclSame(t, env):
    """NVERIFY with the file's own ACL and mode

    FLAGS: nverify file acl all
    CODE: NVF10
    """
    _try_acl_same(t, env, env.opts.usefile, True)
