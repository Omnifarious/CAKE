#ifndef _GMPCXX_largeprime_H_  // -*-c++-*-

#define _GMPCXX_largeprime_H_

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

namespace gmpcxx
{

class liberror : public ::std::runtime_error
{
 public:
   explicit liberror(const ::std::string &arg, const ::std::string &function)
        : runtime_error(arg), func_(function)
   {
   }
   virtual ~liberror() throw () {
   }

 private:
   const ::std::string func_;
};

class Integer
{
 public:
   Integer() {
      mpz_init(num_);
   }
   explicit Integer(unsigned long int num) {
      mpz_init_set_ui(num_, num);
   }
   explicit Integer(signed long int num) {
      mpz_init_set_si(num_, num);
   }
   explicit Integer(double num) {
      mpz_init_set_d(num_, num);
   }
   ~Integer() {
      mpz_clear(num_);
   }

   mpz_t &getNum() {
      return num_;
   }

 private:
   mpz_t num_;

   void operator =(const Integer &rhs);
   Integer(const Integer &rhs);
};

}

#endif
