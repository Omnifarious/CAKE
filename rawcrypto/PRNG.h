#ifndef _EHCRYPTO_PRNG_H_  // -*-c++-*-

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

#define _EHCRYPTO_PRNG_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "cryptotypes.h"
#include <cstddef>

namespace eh {
namespace pract_crypto {

/** \brief Psuedo Random Number Generator.
 *
 * Some of these may be cryptographically secure, and some may not.
 */
class PRNG
{
   typedef ::std::size_t size_t;
 public:
   //! Abstract base classes have empty virtual destructors.
   virtual ~PRNG() {}

   //! If you provide a seed that isn't of this size, the result is undefined.
   virtual size_t seedSize() const {
      return 0;
   }
   /** \brief Seed the PRNG.
    *
    * @param theseed The value to seed the PRNG with, must be seedSize() in size.
    *
    * If theseed isn't of size seedSize() the results are undefined.  An
    * exception may be thrown, or it may be accepted without complaint, or only
    * part of it may be used, or demons may fly out your nose, you just never
    * know.
    */
   virtual void seed(const octet_string &theseed) {
   }

   //! The size of the complete seed, see completeSeed() for details.
   virtual size_t completeSeedSize() const {
      return seedSize();
   }
   /** \brief Set the comlete seed.
    *
    * @param theseed The seed data, must be completeSeedSize() in length.
    *
    * Some PRNGs may have state that is normally not seeded but might still be
    * useful to seed in some situations.  This function will let you seed that
    * state.
    *
    * If theseed isn't of size completeSeedSize() the results are undefined.  An
    * exception may be thrown, or it may be accepted without complaint, or only
    * part of it may be used, or demons may fly out your nose, you just never
    * know.
   */
   virtual void completeSeed(const octet_string &theseed) {
      seed(theseed);
   }

   /** \brief Get a bunch of random octets.
    *
    * @param num_octets How many random octets to get.
    *
    * This function is not guaranteed to satisfy any requests larger than 262144
    * octets (256Kio).  Other reuqests may be arbitrarily truncated, but will
    * always return at least 256Kio.
   */
   virtual const octet_string getRandomOctets(size_t num_octets);
};

} // namespace pract_crypto
} // namespace eh

#endif
