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
#  pragma implementation "PRNG.h"
#endif

#include "PRNG.h"
#include <cstddef>

static const char buf[256 * 1024] = { 0 };

namespace eh {
namespace pract_crypto {

using ::std::size_t;

const octet_string PRNG::getRandomOctets(size_t num_octets)
{
   if(  num_octets > sizeof(buf)  ){
      return octet_string(buf, buf + sizeof(buf));
   } else {
      return octet_string(buf, buf + num_octets);
   }
}

} // namespace pract_crypto
} // namespace eh
