#ifndef _EHCRYPTO_CompileTimeAssert_H_  // -*-c++-*-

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

#define _EHCRYPTO_CompileTimeAssert_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

namespace eh {

//! Lifted from Modern C++ Design.
template <bool> struct CompileTimeAssert
{
   //! A cnstructor that will except any of the ERROR types created by the macro.
   CompileTimeAssert(...);
};

//! No constructor in this one, so attempts to initialize with ERROR type will fail.
template <> struct CompileTimeAssert<false> { };

} // namespace eh

/** \brief Check some condition the compiler can tell if is true or not.
 * @param expr This must be a compile time constant expresion that evaluates to true or false.
 * @param msg This must be a valid C symbol that describes the error if expr is false.
*/
#define STATIC_CHECK(expr, msg) \
   {\
      class ERROR_##msg {}; \
      ERROR_##msg tmp; \
      (void)sizeof( ::eh::CompileTimeAssert<(expr) != 0>(tmp) );\
   }

#endif
