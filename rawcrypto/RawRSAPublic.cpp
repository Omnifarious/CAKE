/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "RawRSAPublic.h"
#include "GMPInteger.h"

namespace eh {
namespace pract_crypto {

using gmp::Integer;

#ifndef DOXYGEN_SHOULD_SKIP_THIS
class RawRSAPublic::Impl
{
 public:
   Integer n_;
};
#endif

RawRSAPublic::RawRSAPublic(const octet_string &n)
     : keybits_(0), pimpl_(new Impl)
{
   toInteger(pimpl_->n_, n);
   keybits_ = mpz_sizeinbase(pimpl_->n_.n(), 2);
}

RawRSAPublic::~RawRSAPublic()
{
   delete pimpl_;
   const_cast<Impl *&>(pimpl_) = 0;
}

const octet_string RawRSAPublic::getN() const
{
   return to_octet_string(pimpl_->n_);
}

const octet_string RawRSAPublic::encryptData(const octet_string &data) const
{
   Integer e(getEncryptE());
   Integer enc;
   Integer orig;
   toInteger(orig, data);
   mpz_powm(enc.n(), orig.n(), e.n(), pimpl_->n_.n());
   return to_octet_string(enc);
}

const octet_string
RawRSAPublic::decryptSignature(const octet_string &signature) const
{
   Integer e(getSignE());
   Integer dec;
   Integer sig;
   toInteger(sig, signature);
   mpz_powm(dec.n(), sig.n(), e.n(), pimpl_->n_.n());
   return to_octet_string(dec);
}

} // namespace pract_crypto
} // namespace eh
