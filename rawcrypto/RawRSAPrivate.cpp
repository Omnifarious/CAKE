/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#ifdef __GNUG__
#  pragma implementation "RawRSAPrivate.h"
#endif

#include "RawRSAPrivate.h"
#include "RawRSAPublic.h"
#include "GMPInteger.h"
#include <stdexcept>
#include <iostream>
#include <cmath>
#include <cassert>
#include <sys/time.h>
#include <unistd.h>
#include <fcntl.h>

namespace eh {
namespace pract_crypto {

using gmp::Integer;

#ifndef DOXYGEN_SHOULD_SKIP_THIS
class RawRSAPrivate::Impl
{
 public:
   Integer p_;
   Integer q_;
   Integer sig_d_;
   Integer dec_d_;
   Integer n_;

   Impl() { }
};
#endif

namespace {
void computeKeyFromPQ(Integer &dsign, Integer &ddec, Integer &p, Integer &q)
{
   using ::std::runtime_error;
   Integer t;
   {
      Integer p_1;
      mpz_sub_ui(p_1.n(), p.n(), 1);
      Integer q_1;
      mpz_sub_ui(q_1.n(), q.n(), 1);
      mpz_lcm(t.n(), p_1.n(), q_1.n());
   }
   {
      Integer three(3LU);
      int res = mpz_invert(dsign.n(), three.n(), t.n());
      if(  res == 0  ){
         throw runtime_error("The impossible happened, there is no "
                             "inverse for 3");
      }
   }
   {
      Integer five(5LU);
      int res = mpz_invert(ddec.n(), five.n(), t.n());
      if(  res == 0  ){
         throw runtime_error("The impossible happened, there is no "
                             "inverse for 5");
      }
   }
}
}

void RawRSAPrivate::initPQ(const octet_string &p, const octet_string &q)
{
   Impl &impl_ = *pimpl_;
   toInteger(impl_.p_, p);
   toInteger(impl_.q_, q);
   {
      int cmp = mpz_cmp(impl_.p_.n(), impl_.q_.n());
      if(  cmp > 0  ){
         mpz_swap(impl_.p_.n(), impl_.q_.n());
      } else if(  cmp == 0  ){
         throw ::std::runtime_error("p and q can't be equal!");
      }
   }
   mpz_mul(impl_.n_.n(), impl_.p_.n(), impl_.q_.n());
   keybits_ = mpz_sizeinbase(pimpl_->n_.n(), 2);
}

RawRSAPrivate::RawRSAPrivate(const octet_string &p, const octet_string &q,
                             const octet_string &d_sign,
                             const octet_string &d_decrypt)
     : keybits_(0), pimpl_(new Impl)
{
   Impl &impl_ = *pimpl_;
   initPQ(p, q);
   toInteger(impl_.sig_d_, d_sign);
   toInteger(impl_.dec_d_, d_decrypt);
}

RawRSAPrivate::RawRSAPrivate(const octet_string &p, const octet_string &q)
     : keybits_(0), pimpl_(new Impl)
{
   Impl &impl_ = *pimpl_;
   initPQ(p, q);
   computeKeyFromPQ(impl_.sig_d_, impl_.dec_d_, impl_.p_, impl_.q_);
}

RawRSAPrivate::~RawRSAPrivate()
{
   delete pimpl_;
   const_cast<Impl *&>(pimpl_) = 0;
   keybits_ = 0;
}

const octet_string RawRSAPrivate::getP() const
{
   return to_octet_string(pimpl_->p_);
}

const octet_string RawRSAPrivate::getQ() const
{
   return to_octet_string(pimpl_->q_);
}

const octet_string RawRSAPrivate::getN() const
{
   return to_octet_string(pimpl_->n_);
}

const octet_string RawRSAPrivate::getSignD() const
{
   return to_octet_string(pimpl_->sig_d_);
}

const octet_string RawRSAPrivate::getDecryptD() const
{
   return to_octet_string(pimpl_->dec_d_);
}

const octet_string
RawRSAPrivate::createSignature(const octet_string &data) const
{
   Impl &impl_ = *pimpl_;
   Integer signature;
   Integer sigdat;
   toInteger(sigdat, data);
   mpz_powm(signature.n(), sigdat.n(), impl_.sig_d_.n(), impl_.n_.n());
   return to_octet_string(signature);
}

const octet_string RawRSAPrivate::decryptData(const octet_string &data) const
{
   Impl &impl_ = *pimpl_;
   Integer dec;
   Integer enc;
   toInteger(enc, data);
   mpz_powm(dec.n(), enc.n(), impl_.dec_d_.n(), impl_.n_.n());
   return to_octet_string(dec);
}

RawRSAPublic *RawRSAPrivate::newPublic() const
{
   return new RawRSAPublic(to_octet_string(pimpl_->n_));
}

namespace {
inline unsigned int computePrimeBits()
{
   const unsigned long jan2002 = 1009843200U;
   const unsigned long jan2030 = 1893456000U;
   const unsigned int jan2002bits = 2048;
   const unsigned int jan2030bits = 5632;
   using ::std::log;
   using ::std::exp;
   timeval tv;
   gettimeofday(&tv, 0);
   double growth = log(double(jan2030bits) / jan2002bits);
   double now = tv.tv_sec + tv.tv_usec / 1.0e6;
   double frac = (now - jan2002) / (jan2030 - jan2002);
   double keybits = exp(frac * growth) * jan2002bits;
   return (unsigned int)(keybits / 2 + 0.5);
}

inline unsigned char firstByteMask(unsigned int readbits)
{
   if(  readbits % 8 == 0  ){
      return 0xffU;
   } else {
      return 0xffU >> (8 - (readbits % 8));
   }
}

::std::ostream &operator <<(::std::ostream &os, Integer &val)
{
   char buf[65536 * 2];
   mpz_get_str(buf, 10, val.n());
   os << buf << ' ';
   mpz_get_str(buf, 2, val.n());
   return os << buf;
}

void generateRSAPrime(Integer &prime, unsigned int primebits)
{
   using ::std::runtime_error;
   if(  primebits < 1024  ){
      throw runtime_error("Two few bits in the prime.");
   }
   static const unsigned int maxbytes = 65536 / 8;
   Integer floor;
   mpz_ui_pow_ui(floor.n(), 2U, primebits - 1);
   mpz_realloc2(prime.n(), primebits);
   const unsigned int readbits = primebits - 2;
   const int bytesperprime = (readbits / 8) + ((readbits % 8) ? 1 : 0);
   const unsigned char mask = firstByteMask(readbits);
   int fd = open("/dev/urandom", O_RDONLY);
   if(  fd < 0  ){
      throw runtime_error("open of /dev/urandom failed");
   }
   for(  unsigned int loopcount = 100 * primebits * 2;
         loopcount > 0; --loopcount
   ){
      unsigned char randbytes[maxbytes];
      int rdbytes = read(fd, randbytes, bytesperprime);
      if(  rdbytes < 0  || rdbytes != bytesperprime  ){
         throw runtime_error("read of bytes from /dev/urandom returned "
                             "unexpected results.");
      }
      randbytes[0] &= mask;
      mpz_import(prime.n(), bytesperprime, 1, sizeof(randbytes[0]),
                 0, 0, randbytes);
      mpz_mul_ui(prime.n(), prime.n(), 2U);
      assert(mpz_cmp(floor.n(), prime.n()) > 0);
      mpz_add(prime.n(), prime.n(), floor.n());
      if(  !(mpz_divisible_ui_p(prime.n(), 3U) ||
             mpz_divisible_ui_p(prime.n(), 5U))
      ){
         mpz_add_ui(prime.n(), prime.n(), 1U);
//         ::std::cerr << "testing: " << prime << "\n";
         if(  mpz_probab_prime_p(prime.n(), 70) != 0  ){
            close(fd);
            return;
         }
      }
   }
   close(fd);
   throw runtime_error("A miracle occured, we ran out of tries.");
}
}

RawRSAPrivate *RawRSAPrivate::newRandomKey()
{
   unsigned int primebits = computePrimeBits();
   Integer p;
   generateRSAPrime(p, primebits);
   Integer q;
   generateRSAPrime(q, primebits);
   return new RawRSAPrivate(to_octet_string(p), to_octet_string(q));
}

} // namespace pract_crypto
} // namespace eh
