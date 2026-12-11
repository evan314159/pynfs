from .st_create_session import create_session
from xdrdef.nfs4_const import *
from .environment import check, fail, use_obj, bad_sessionid, create_file
from .environment import get_invalid_utf8strings
from .compat40 import ported40
from xdrdef.nfs4_type import channel_attrs4
import nfs_ops
op = nfs_ops.NFS4ops()
import nfs4lib

def testSupported(t, env):
    """Do a simple SECINFO

    FLAGS: all
    CODE: SEC1
    """
    name = env.testname(t)
    sess = env.c1.new_client_session(env.testname(t))

    # Create a tmpfile for testing
    owner = b"owner_%s" % name
    path = sess.c.homedir + [name]
    res = create_file(sess, owner, path, access=OPEN4_SHARE_ACCESS_WRITE)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    # Get the filehandle of the tmpfile's parent dir
    res = sess.compound(use_obj(sess.c.homedir) + [op.getfh()])
    check(res)
    fh_p = res.resarray[-1].object

    # Just do a simple SECINFO
    res = sess.compound([op.putfh(fh_p), op.secinfo(name)])
    check(res)

    # Cleanup
    res = sess.compound([op.putfh(fh), op.close(0, stateid)])
    check(res)

def testSupported2(t, env):
    """GETFH after do a SECINFO_NO_NAME or SECINFO
       result in a NOFILEHANDLE error, See rfc 5661 section 2.6.3.1.1.8

    FLAGS: all
    CODE: SEC2
    """
    name = env.testname(t)
    sess = env.c1.new_client_session(env.testname(t))

    # Create a tmpfile for testing
    owner = b"owner_%s" % name
    path = sess.c.homedir + [name]
    res = create_file(sess, owner, path, access=OPEN4_SHARE_ACCESS_WRITE)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    # Get the filehandle of the tmpfile's parent dir
    res = sess.compound(use_obj(sess.c.homedir) + [op.getfh()])
    check(res)
    fh_p = res.resarray[-1].object

    # GETFH after do a SECINFO should get error NFS4ERR_NOFILEHANDLE
    res = sess.compound([op.putfh(fh_p), op.secinfo(name), op.getfh()])
    check(res, NFS4ERR_NOFILEHANDLE)

    # Cleanup
    res = sess.compound([op.putfh(fh), op.close(0, stateid)])
    check(res)

# Tests ported from nfs4.0/servertests/st_secinfo.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.

@ported40
def testValid(t, env):
    """SECINFO on existing file

    FLAGS: secinfo all ported40
    XDEPEND:
    CODE: SEC1-40
    """
    c = env.c1
    dir = env.opts.usefile[:-1]
    filename = env.opts.usefile[-1]
    ops = c.use_obj(dir)
    ops += [op.secinfo(filename)]
    res = c.compound(ops)
    check(res)
    # Make sure at least one security mechanisms is returned.
    # RFC 8881 section 18.29.3 does not say the list cannot be empty.
    # pynfs takes the strictest reading.
    if len(res.resarray[-1].switch.switch) == 0:
        t.fail("SECINFO returned empty mechanism list")

@ported40
def testNotDir(t, env):
    """SECINFO with cfh not a directory should return NFS4ERR_NOTDIR

    FLAGS: secinfo all ported40
    XDEPEND: SEC1-40
    CODE: SEC2-40
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [op.secinfo(b'foo')]
    res = c.compound(ops)
    check(res, NFS4ERR_NOTDIR, "SECINFO with cfh a file")

@ported40
def testVaporFile(t, env):
    """SECINFO on non-existing object should return NFS4ERR_NOENT

    FLAGS: secinfo all ported40
    XDEPEND: SEC1-40
    CODE: SEC3
    """
    c = env.c1
    newdir = c.homedir + [t.word()]
    res = c.create_obj(newdir)
    check(res)
    ops = c.use_obj(newdir)
    ops += [op.secinfo(b'vapor')]
    res = c.compound(ops)
    check(res, NFS4ERR_NOENT, "SECINFO on nonexistant file %s/vapor" % t.word())

@ported40
def testNoFh(t, env):
    """SECINFO should fail with NFS4ERR_NOFILEHANDLE if no cfh

    FLAGS: secinfo all ported40
    XDEPEND: SEC1-40
    CODE: SEC4
    """
    c = env.c1
    ops = [op.secinfo(b'vapor')]
    res = c.compound(ops)
    check(res, NFS4ERR_NOFILEHANDLE, "SECINFO with no <cfh>")

@ported40
def testZeroLenName(t, env):
    """SECINFO with zero length name should return NFS4ERR_INVAL

    FLAGS: secinfo all ported40
    XDEPEND: SEC1-40
    CODE: SEC5
    """
    c = env.c1
    newdir = c.homedir + [t.word()]
    res = c.create_obj(newdir)
    check(res)
    ops = c.use_obj(newdir)
    ops += [op.secinfo(b'')]
    res = c.compound(ops)
    check(res, NFS4ERR_INVAL, "SECINFO with zero-length name")

@ported40
def testInvalidUtf8(t, env):
    """SECINFO with bad UTF-8 name strings should return NFS4ERR_INVAL

    FLAGS: secinfo utf8 ganesha ported40
    XDEPEND: SEC1-40
    CODE: SEC6
    """
    c = env.c1
    newdir = c.homedir + [t.word()]
    res = c.create_obj(newdir)
    check(res)
    baseops = c.use_obj(newdir)
    for name in get_invalid_utf8strings():
        res = c.compound(baseops + [op.secinfo(name)])
        check(res, NFS4ERR_INVAL, "SECINFO of non-existant file with invalid "
                                  "utf8 name %s" % repr(name))

@ported40
def testRPCSEC_GSS(t, env):
    """SECINFO must return at least RPCSEC_GSS

    per section 2.2.1.1 of RFC 8881

    FLAGS: secinfo gss ported40
    XDEPEND: SEC1-40
    CODE: SEC7
    """
    c = env.c1
    dir = env.opts.usefile[:-1]
    filename = env.opts.usefile[-1]
    ops = c.use_obj(dir)
    ops += [op.secinfo(filename)]
    res = c.compound(ops)
    check(res)
    # Make sure at least one security mechanisms is RPCSEC_GSS.
    # RFC 8881 section 2.2.1.1 says a server MUST implement RPCSEC_GSS,
    # but does not say SECINFO must list it.  pynfs takes the strictest
    # reading.
    # XXX Check contents of triples more carefully
    mech_list = res.resarray[-1].switch.switch
    for triple in mech_list:
        if triple.flavor == 6: # RPCSEC_GSS
            return
    t.fail("SECINFO returned mechanism list without RPCSEC_GSS")
