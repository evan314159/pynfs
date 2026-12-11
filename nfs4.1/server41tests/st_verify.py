# VERIFY tests ported from nfs4.0/servertests/st_verify.py.  The ported
# tests keep their 4.0 codes and carry the ported40 flag.
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import nfsace4
import nfs_ops
op = nfs_ops.NFS4ops()
import nfs4lib
from .environment import check, fail, unsupported, do_getattrdict, use_obj

# The VERIFY tests here and the NVERIFY tests in st_nverify.py share these
# helpers.  nverify=False sends VERIFY, nverify=True sends NVERIFY.  When
# the attributes match, VERIFY returns NFS4_OK and NVERIFY returns
# NFS4ERR_SAME; when they differ, VERIFY returns NFS4ERR_NOT_SAME and
# NVERIFY returns NFS4_OK (RFC 8881 sections 18.31.3 and 18.15.3).

def _op(nverify):
    return op.nverify if nverify else op.verify

def _name(nverify):
    return "NVERIFY" if nverify else "VERIFY"

def _same(nverify):
    return NFS4ERR_SAME if nverify else NFS4_OK

def _not_same(nverify):
    return NFS4_OK if nverify else NFS4ERR_NOT_SAME

def _supported_attrs(sess, path):
    return do_getattrdict(sess, path, [FATTR4_SUPPORTED_ATTRS])[FATTR4_SUPPORTED_ATTRS]

def _try_mand(t, env, path, nverify=False):
    sess = env.c1.new_client_session(env.testname(t))
    mand_bits = [attr.bitnum for attr in env.attr_info
                 if attr.mandatory and attr.name != 'rdattr_error']
    dict = do_getattrdict(sess, path, mand_bits)
    ops = use_obj(path) + [_op(nverify)(dict)] + use_obj(path)
    res = sess.compound(ops)
    check(res, _same(nverify),
          "%s mandatory attributes against getattr" % _name(nverify))

def _try_type(t, env, path, type, nverify=False):
    sess = env.c1.new_client_session(env.testname(t))
    ops = use_obj(path) + [_op(nverify)({FATTR4_TYPE: type})] + use_obj(path)
    res = sess.compound(ops)
    check(res, _same(nverify),
          "%s type of /%s" % (_name(nverify), b'/'.join(path)))

def _try_changed_size(t, env, path, nverify=False):
    sess = env.c1.new_client_session(env.testname(t))
    dict = do_getattrdict(sess, path, [FATTR4_SIZE])
    dict[FATTR4_SIZE] += 1
    ops = use_obj(path) + [_op(nverify)(dict)] + use_obj(path)
    res = sess.compound(ops)
    check(res, _not_same(nverify), "%s incorrect size" % _name(nverify))

def _try_write_only(t, env, path, nverify=False):
    sess = env.c1.new_client_session(env.testname(t))
    baseops = use_obj(path)
    wo = [attr for attr in env.attr_info
          if attr.writeonly or attr.name == 'rdattr_error']
    for attr in wo:
        ops = baseops + [_op(nverify)({attr.bitnum: attr.sample})]
        res = sess.compound(ops)
        check(res, NFS4ERR_INVAL,
              "%s with attr %s" % (_name(nverify), attr.name))

def _try_unsupported(t, env, path, nverify=False):
    sess = env.c1.new_client_session(env.testname(t))
    baseops = use_obj(path)
    supp_mask = _supported_attrs(sess, path)
    unsupp = [attr for attr in env.attr_info if not (attr.mask & supp_mask)]
    for attr in unsupp:
        ops = baseops + [_op(nverify)({attr.bitnum: attr.sample})]
        res = sess.compound(ops)
        if env.opts.minorversion < 2 and attr.bitnum > FATTR4_FS_CHARSET_CAP:
            # An NFSv4.2 attribute sent with minor version 1.  RFC 8178
            # section 8.2: "When an attribute is used that is not known
            # in the specified minor version, NFS4ERR_INVAL (as opposed
            # to NFS4ERR_ATTRNOTSUPP) should be returned."  That is a
            # recommendation, so NFS4ERR_ATTRNOTSUPP only warns.
            check(res, NFS4ERR_INVAL, warnlist=[NFS4ERR_ATTRNOTSUPP],
                  msg="%s with attr %s, which minor version 1 does not define"
                  % (_name(nverify), attr.name))
        elif attr.writeonly or attr.bitnum in _not_gettable:
            # 4.0 has no delegated time attributes.  RFC 9754 section 5
            # says they are invalid with VERIFY and NVERIFY, so INVAL is
            # as good as ATTRNOTSUPP.
            check(res, [NFS4ERR_ATTRNOTSUPP, NFS4ERR_INVAL],
                  "%s with unsupported attr %s" % (_name(nverify), attr.name))
        else:
            check(res, NFS4ERR_ATTRNOTSUPP,
                  "%s with unsupported attr %s" % (_name(nverify), attr.name))

# Attributes whose value can change between a GETATTR and the VERIFY
# that follows it, even when nothing touches the file.
_volatile = [FATTR4_TIME_ACCESS, FATTR4_SPACE_AVAIL, FATTR4_SPACE_FREE,
             FATTR4_SPACE_USED, FATTR4_FILES_AVAIL, FATTR4_FILES_FREE,
             FATTR4_QUOTA_AVAIL_HARD, FATTR4_QUOTA_AVAIL_SOFT,
             FATTR4_QUOTA_USED, FATTR4_RDATTR_ERROR]

# RFC 9754 section 5: the delegated time attributes "are invalid to be
# used with GETATTR, VERIFY, and NVERIFY".
_not_gettable = [FATTR4_TIME_DELEG_ACCESS, FATTR4_TIME_DELEG_MODIFY]

def _try_each_attr(t, env, path, nverify=False):
    """VERIFY or NVERIFY each readable supported attribute on its own,
    with the value GETATTR returned for it"""
    sess = env.c1.new_client_session(env.testname(t))
    supp_mask = _supported_attrs(sess, path)
    # env.attr_info lacks mode_set_masked, which is write-only (RFC 8881
    # section 6.2.5), so take the write-only attributes from nfs4lib.
    writeonly = [b for b, a in nfs4lib.attr_info.items() if not a.readable]
    bits = [b for b in nfs4lib.bitmap2list(supp_mask)
            if b not in _volatile + _not_gettable + writeonly]
    attrs = do_getattrdict(sess, path, bits)
    wrong = []
    for bit, value in attrs.items():
        res = sess.compound(use_obj(path) + [_op(nverify)({bit: value})])
        if res.status != _same(nverify):
            wrong.append("%s (%s)" % (nfs4lib.bitnum2attr.get(bit, str(bit)),
                                      nfsstat4[res.status]))
    if wrong:
        fail("%s of the value GETATTR returned did not match for: %s"
             % (_name(nverify), ", ".join(wrong)))

def _get_acl(t, env, sess, path):
    if not _supported_attrs(sess, path) & (1 << FATTR4_ACL):
        t.fail_support("acl attribute not supported")
    return do_getattrdict(sess, path, [FATTR4_ACL, FATTR4_MODE])

def _try_acl_differs(t, env, path, nverify=False):
    """An ACL with one more ACE than the file's ACL does not match, and
    neither does the file's ACL together with a wrong mode"""
    sess = env.c1.new_client_session(env.testname(t))
    attrs = _get_acl(t, env, sess, path)
    acl = attrs[FATTR4_ACL]
    extra = nfsace4(ACE4_ACCESS_DENIED_ACE_TYPE, 0,
                    ACE4_WRITE_NAMED_ATTRS, b"EVERYONE@")
    res = sess.compound(use_obj(path) + [_op(nverify)({FATTR4_ACL: acl + [extra]})])
    check(res, _not_same(nverify),
          "%s of an ACL with an extra ACE" % _name(nverify))
    res = sess.compound(use_obj(path) +
                        [_op(nverify)({FATTR4_ACL: acl,
                                       FATTR4_MODE: attrs[FATTR4_MODE] ^ 0o1})])
    check(res, _not_same(nverify),
          "%s of the file's ACL and a wrong mode" % _name(nverify))

def _try_acl_same(t, env, path, nverify=False):
    """The file's own ACL and mode match"""
    sess = env.c1.new_client_session(env.testname(t))
    attrs = _get_acl(t, env, sess, path)
    res = sess.compound(use_obj(path) + [_op(nverify)(attrs)])
    check(res, _same(nverify), "%s of the file's ACL and mode" % _name(nverify))

####################################################

def testMandFile(t, env):
    """VERIFY mandatory attributes against getattr

    FLAGS: verify file all ported40
    CODE: VF1r
    """
    _try_mand(t, env, env.opts.usefile, False)

def testMandDir(t, env):
    """VERIFY mandatory attributes against getattr

    FLAGS: verify dir all ported40
    CODE: VF1d
    """
    _try_mand(t, env, env.opts.usedir, False)

def testMandLink(t, env):
    """VERIFY mandatory attributes against getattr

    FLAGS: verify symlink all ported40
    CODE: VF1a
    """
    _try_mand(t, env, env.opts.uselink, False)

def testMandBlock(t, env):
    """VERIFY mandatory attributes against getattr

    FLAGS: verify block all ported40
    CODE: VF1b
    """
    _try_mand(t, env, env.opts.useblock, False)

def testMandChar(t, env):
    """VERIFY mandatory attributes against getattr

    FLAGS: verify char all ported40
    CODE: VF1c
    """
    _try_mand(t, env, env.opts.usechar, False)

def testMandFifo(t, env):
    """VERIFY mandatory attributes against getattr

    FLAGS: verify fifo all ported40
    CODE: VF1f
    """
    _try_mand(t, env, env.opts.usefifo, False)

def testMandSocket(t, env):
    """VERIFY mandatory attributes against getattr

    FLAGS: verify socket all ported40
    CODE: VF1s
    """
    _try_mand(t, env, env.opts.usesocket, False)

def testTypeFile(t, env):
    """VERIFY type of testtree files

    FLAGS: verify file all ported40
    CODE: VF2r
    """
    _try_type(t, env, env.opts.usefile, NF4REG, False)

def testTypeDir(t, env):
    """VERIFY type of testtree files

    FLAGS: verify dir all ported40
    CODE: VF2d
    """
    _try_type(t, env, env.opts.usedir, NF4DIR, False)

def testTypeLink(t, env):
    """VERIFY type of testtree files

    FLAGS: verify symlink all ported40
    CODE: VF2a
    """
    _try_type(t, env, env.opts.uselink, NF4LNK, False)

def testTypeBlock(t, env):
    """VERIFY type of testtree files

    FLAGS: verify block all ported40
    CODE: VF2b
    """
    _try_type(t, env, env.opts.useblock, NF4BLK, False)

def testTypeChar(t, env):
    """VERIFY type of testtree files

    FLAGS: verify char all ported40
    CODE: VF2c
    """
    _try_type(t, env, env.opts.usechar, NF4CHR, False)

def testTypeFifo(t, env):
    """VERIFY type of testtree files

    FLAGS: verify fifo all ported40
    CODE: VF2f
    """
    _try_type(t, env, env.opts.usefifo, NF4FIFO, False)

def testTypeSocket(t, env):
    """VERIFY type of testtree files

    FLAGS: verify socket all ported40
    CODE: VF2s
    """
    _try_type(t, env, env.opts.usesocket, NF4SOCK, False)

def testBadSizeFile(t, env):
    """VERIFY with bad size of testtree files

    FLAGS: verify file all ported40
    CODE: VF3r
    """
    _try_changed_size(t, env, env.opts.usefile, False)

def testBadSizeDir(t, env):
    """VERIFY with bad size of testtree files

    FLAGS: verify dir all ported40
    CODE: VF3d
    """
    _try_changed_size(t, env, env.opts.usedir, False)

def testBadSizeLink(t, env):
    """VERIFY with bad size of testtree files

    FLAGS: verify symlink all ported40
    CODE: VF3a
    """
    _try_changed_size(t, env, env.opts.uselink, False)

def testBadSizeBlock(t, env):
    """VERIFY with bad size of testtree files

    FLAGS: verify block all ported40
    CODE: VF3b
    """
    _try_changed_size(t, env, env.opts.useblock, False)

def testBadSizeChar(t, env):
    """VERIFY with bad size of testtree files

    FLAGS: verify char all ported40
    CODE: VF3c
    """
    _try_changed_size(t, env, env.opts.usechar, False)

def testBadSizeFifo(t, env):
    """VERIFY with bad size of testtree files

    FLAGS: verify fifo all ported40
    CODE: VF3f
    """
    _try_changed_size(t, env, env.opts.usefifo, False)

def testBadSizeSocket(t, env):
    """VERIFY with bad size of testtree files

    FLAGS: verify socket all ported40
    CODE: VF3s
    """
    _try_changed_size(t, env, env.opts.usesocket, False)

def testNoFh(t, env):
    """VERIFY without (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: verify emptyfh all ported40
    CODE: VF4
    """
    sess = env.c1.new_client_session(env.testname(t))
    res = sess.compound([_op(False)({FATTR4_SIZE: 17})])
    check(res, NFS4ERR_NOFILEHANDLE, "VERIFY with no <cfh>")

def testWriteOnlyFile(t, env):
    """VERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: verify file all ported40
    CODE: VF5r
    """
    _try_write_only(t, env, env.opts.usefile, False)

def testWriteOnlyDir(t, env):
    """VERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: verify dir all ported40
    CODE: VF5d
    """
    _try_write_only(t, env, env.opts.usedir, False)

def testWriteOnlyLink(t, env):
    """VERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: verify symlink all ported40
    CODE: VF5a
    """
    _try_write_only(t, env, env.opts.uselink, False)

def testWriteOnlyBlock(t, env):
    """VERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: verify block all ported40
    CODE: VF5b
    """
    _try_write_only(t, env, env.opts.useblock, False)

def testWriteOnlyChar(t, env):
    """VERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: verify char all ported40
    CODE: VF5c
    """
    _try_write_only(t, env, env.opts.usechar, False)

def testWriteOnlyFifo(t, env):
    """VERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: verify fifo all ported40
    CODE: VF5f
    """
    _try_write_only(t, env, env.opts.usefifo, False)

def testWriteOnlySocket(t, env):
    """VERIFY with write-only attribute should return NFS4ERR_INVAL

    FLAGS: verify socket all ported40
    CODE: VF5s
    """
    _try_write_only(t, env, env.opts.usesocket, False)

def testUnsupportedFile(t, env):
    """VERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: verify file all ported40
    CODE: VF7r
    """
    _try_unsupported(t, env, env.opts.usefile, False)

def testUnsupportedDir(t, env):
    """VERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: verify dir all ported40
    CODE: VF7d
    """
    _try_unsupported(t, env, env.opts.usedir, False)

def testUnsupportedLink(t, env):
    """VERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: verify symlink all ported40
    CODE: VF7a
    """
    _try_unsupported(t, env, env.opts.uselink, False)

def testUnsupportedBlock(t, env):
    """VERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: verify block all ported40
    CODE: VF7b
    """
    _try_unsupported(t, env, env.opts.useblock, False)

def testUnsupportedChar(t, env):
    """VERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: verify char all ported40
    CODE: VF7c
    """
    _try_unsupported(t, env, env.opts.usechar, False)

def testUnsupportedFifo(t, env):
    """VERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: verify fifo all ported40
    CODE: VF7f
    """
    _try_unsupported(t, env, env.opts.usefifo, False)

def testUnsupportedSocket(t, env):
    """VERIFY with an unsupported attribute should return NFS4ERR_ATTRNOTSUPP

    FLAGS: verify socket all ported40
    CODE: VF7s
    """
    _try_unsupported(t, env, env.opts.usesocket, False)

def testEachAttrFile(t, env):
    """VERIFY each supported attribute with the value GETATTR returned

    Covers attributes outside the REQUIRED set, such as
    suppattr_exclcreat and fs_layout_types, which a server can leave out
    of its comparison.  Attributes that change on their own (free space,
    time_access) are skipped.

    FLAGS: verify file all
    CODE: VF8r
    """
    _try_each_attr(t, env, env.opts.usefile, False)

def testEachAttrDir(t, env):
    """VERIFY each supported attribute with the value GETATTR returned

    FLAGS: verify dir all
    CODE: VF8d
    """
    _try_each_attr(t, env, env.opts.usedir, False)

def testAclDiffers(t, env):
    """VERIFY with an ACL that differs from the file's ACL

    An ACL with one more ACE than the file's ACL does not match.  The
    file's ACL together with a wrong mode does not match either, which
    checks that the attributes after acl are compared too.

    FLAGS: verify file acl all
    CODE: VF9
    """
    _try_acl_differs(t, env, env.opts.usefile, False)

def testAclSame(t, env):
    """VERIFY with the file's own ACL and mode

    FLAGS: verify file acl all
    CODE: VF10
    """
    _try_acl_same(t, env, env.opts.usefile, False)
