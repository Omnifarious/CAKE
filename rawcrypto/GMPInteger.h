#ifndef _EHCRYPT_GMPInteger_H_  // -*-c++-*-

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

#define _EHCRYPT_GMPInteger_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include <gmp.h>
#include <string>
#include <stdexcept>
#include "cryptotypes.h"

namespace eh {
namespace gmp {

/** \brief An exception class for GMP library errors.
*/
class liberror : public ::std::runtime_error
{
 public:
   /** \brief Construct a liberror from a reason and a function
    * @param arg Descruption of the error, passed up to runtime_error
    * @param function Which gmp function did the error occur in?
    */
   liberror(const ::std::string &arg, const ::std::string &function)
        : runtime_error(arg), func_(function)
   {
   }
   virtual ~liberror() throw () {
   }

 private:
   const ::std::string func_;
};

/** \brief This class wraps the creation and destruction of GMP integers to make their lifetimes easier to handle in C++.
 *
 * <a
 * href="http://swox.com/gmp/manual/Integer-Functions.html#Integer%20Functions">The
 * section of the GMP manual describing GMP integers</a>.
 */
class Integer
{
 public:
   //! Construct an Integer initialized to 0.
   Integer() {
      mpz_init(num_);
   }
   //! Construct an Integer initialized to num.
   explicit Integer(unsigned long int num) {
      mpz_init_set_ui(num_, num);
   }
   //! Construct an Integer initialized to num.
   explicit Integer(signed long int num) {
      mpz_init_set_si(num_, num);
   }
   //! Construct an Integer initialized to the integer portion of num.
   explicit Integer(double num) {
      mpz_init_set_d(num_, num);
   }
   //! Free the storage occupied by the mpz_t inside.
   ~Integer() {
      mpz_clear(num_);
   }

   //! Fetch a reference to the internal GMP mpz_t type.
   mpz_t &n() {
      return num_;
   }

 private:
   mpz_t num_;

   const Integer &operator =(const Integer &rhs);
   Integer(const Integer &rhs);
};

inline void toInteger(Integer &n, const pract_crypto::octet_string &str);
const pract_crypto::octet_string to_octet_string(Integer &n);

//-----------------------------inline functions--------------------------------

inline void toInteger(Integer &n, const pract_crypto::octet_string &str)
{
   if(  str.size() <= 0  ){
      mpz_set_ui(n.n(), 0U);
   } else {
      mpz_import(n.n(), str.size(), 1, 1, 0, 0, str.data());
   }
}

} // namespace gmp
} // namespace eh

#endif
