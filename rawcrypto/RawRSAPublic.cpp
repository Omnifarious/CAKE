/* CAKE - Key Addressed Crypto Encapsulation reference protocol implementation
 * Copyright (C) 2003 Eric M. Hopper <hopper@omnifarious.org>
 *
 *   This program is free software; you can redistribute it and/or modify it
 *   under the terms of the GNU Lesser General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or (at your
 *   option) any later version.
 *
 *   This program is distributed in the hope that it will be useful, but WITHOUT
 *   ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 *   FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 *   License for more details.
 *
 *   You should have received a copy of the GNU Lesser General Public License
 *   along with this program; if not, write to the Free Software Foundation,
 *   Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#ifdef __GNUG__
#  pragma implementation "RawRSAPublic.h"
#endif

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
   Integer sig_e_;
   Integer enc_e_;

   Impl() : sig_e_(3UL), enc_e_(5UL) { }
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
   Impl &impl_ = *pimpl_;
   Integer enc;
   Integer orig;
   toInteger(orig, data);
   mpz_powm(enc.n(), orig.n(), impl_.enc_e_.n(), impl_.n_.n());
   return to_octet_string(enc);
}

const octet_string
RawRSAPublic::decryptSignature(const octet_string &signature) const
{
   Impl &impl_ = *pimpl_;
   Integer dec;
   Integer sig;
   toInteger(sig, signature);
   mpz_powm(dec.n(), sig.n(), impl_.sig_e_.n(), impl_.n_.n());
   return to_octet_string(dec);
}

} // namespace pract_crypto
} // namespace eh
