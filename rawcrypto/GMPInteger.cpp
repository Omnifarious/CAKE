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
#  pragma implementation "GMPInteger.h"
#endif

#include "GMPInteger.h"
#include "cryptotypes.h"
#include <cassert>

namespace eh {
namespace gmp {

const pract_crypto::octet_string to_octet_string(Integer &n)
{
   pract_crypto::octet_string ret;
   if(  mpz_cmp_ui(n.n(), 0) != 0  ){
      char *tmp = 0;
      size_t count = mpz_sizeinbase(n.n(), 16);
      count = (count / 2) + (count % 2);
      try {
         tmp = new char[count];
         size_t outcount = 0;
         mpz_export(tmp, &outcount, 1, 1, 0, 0, n.n());
         assert(outcount == count);
         ret = ::std::string(tmp, tmp + outcount);
         delete[] tmp;
         tmp = 0;
      } catch(  ...  ){
         delete[] tmp;
         tmp = 0;
      }
   }
   return ret;
}

} // namespace gmp
} // namespace eh
