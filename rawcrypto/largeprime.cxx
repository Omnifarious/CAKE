#ifdef __GNUG__
#  pragma implementation "largeprime.h"
#endif

#include "largeprime.h"
#include <stdexcept>
#include <cstdio>
#include <gmp.h>
#include <cstdlib>
#include <unistd.h>
#include <fcntl.h>
#include <cassert>
#include <iostream>

using ::std::range_error;
using ::std::runtime_error;
using ::gmpcxx::Integer;

::std::ostream &operator <<(::std::ostream &os, Integer &val)
{
   char buf[65536 * 2];
   mpz_get_str(buf, 10, val.getNum());
   os << buf << ' ';
   mpz_get_str(buf, 2, val.getNum());
   return os << buf;
}

static void print_int(const char *name, Integer &val)
{
   using ::std::cout;
   cout << name << " == " << val << '\n';
}

::std::string asMPI(Integer &val)
{
   const size_t valsize = (mpz_sizeinbase(val.getNum(), 16) + 1U) / 2U;
   if(  valsize > (65536 / 8)  ){
      throw range_error("val to big to be represented as MPI integer.");
   }
   unsigned char *tmp = new unsigned char[valsize];
   try {
      size_t count = 0;
      mpz_export(tmp, &count, 1, 1, 0, 0, val.getNum());
      assert(count <= valsize);
      ::std::string retstr;
      if(  count == 0  ){
         static unsigned char mpi_zero[3] = { 0, 0, 0 };
         retstr = ::std::string(mpi_zero, mpi_zero + 3);
      } else {
         assert(tmp[0] != 0);
         unsigned char top;
         for(  top = 7; (top > 0)  &&  (1 << top) > tmp[0]; --top  )
            ;
         unsigned int bits = 8 * (count - 1) + (top + 1);
         if(  bits >= 65536  ){
            throw range_error("val to big to be represented as MPI integer.");
         }
         retstr += static_cast<unsigned char>((bits >> 8) & 0xffU);
         retstr += static_cast<unsigned char>(bits & 0xffU);
         retstr += ::std::string(tmp, tmp + count);
      }
      delete []tmp;
      return retstr;
   } catch(  ...  ){
      delete []tmp;
      throw;
   }
}

//! Generate a large prime p such that 2^(exp * 8 + 1)  < p <= 2(exp * 8)
void generateLargePrime(Integer &prime, unsigned int exp, bool verbose)
{
   static const unsigned int maxbytes = 65536 / 8;
   if(  exp > maxbytes  )
   {
      throw ::std::runtime_error("exp too large");
   }
   unsigned char randbytes[maxbytes];
   unsigned int loopcount = 800 * exp;
   Integer floor;

   assert(exp <= maxbytes);
   mpz_realloc2(floor.getNum(), exp * 8U + 2U);
   mpz_ui_pow_ui(floor.getNum(), 2U, exp * 8U);
   mpz_realloc2(prime.getNum(), exp * 8U + 2U);
   int fd = open("/dev/urandom", O_RDONLY);
   if(  fd < 0  ){
      throw runtime_error("open of /dev/urandom failed");
   }
   for(  ; loopcount > 0; --loopcount  ){
      int rdbytes = read(fd, randbytes, exp);
      if(  rdbytes < 0  ||  static_cast<unsigned int>(rdbytes) != exp  ){
         throw runtime_error("read of bytes from /dev/urandom returned "
                             "unexpected results.");
      }
      randbytes[exp - 1] |= 1;
      mpz_import(prime.getNum(), exp, 1, sizeof(randbytes[0]),
                 0, 0, randbytes);
      mpz_add(prime.getNum(), prime.getNum(), floor.getNum());
      if(  verbose  &&  (loopcount % exp) == 0  ){
         ::std::cout << "mpz_import(prime, " << exp << ", 1, "
                     << sizeof(randbytes[0]) << ", 0, 0, randbytes)\n";
         print_int("testing prime", prime);
      }
      if(  mpz_probab_prime_p(prime.getNum(), 70) != 0  ){
         return;
      }
   }
   throw runtime_error("A miracle occured, we ran out of tries.");
}

void generateRSAPrime(Integer &prime, unsigned int exp, bool verbose)
{
   bool done = false;
   int count = 0;
   do {
      done = true;
      ++count;
      generateLargePrime(prime, exp, false);
      Integer tmp;
      mpz_sub_ui(tmp.getNum(), prime.getNum(), 1);
      if(  mpz_divisible_ui_p(tmp.getNum(), 3) ||
           mpz_divisible_ui_p(tmp.getNum(), 5)
      ){
         done = false;
      }
   } while(  !done  &&  count <= 15  );
   if(  !done  ){
      throw runtime_error("We ran out of tries for an RSA safe prime.");
   }
}

const ::std::string lengthEncode(size_t len)
{
   using ::std::string;
   if(  len > 8383  ){
      unsigned char pkthdr[5];
      pkthdr[0] = 0xffU;
      pkthdr[1] = (len >> 24) & 0xffU;
      pkthdr[2] = (len >> 16) & 0xffU;
      pkthdr[3] = (len >> 8) & 0xffU;
      pkthdr[4] = len & 0xffu;
      return string(pkthdr, pkthdr + 4);
   } else if(  len > 191  ){
      unsigned char pkthdr[2];
      len -= 192;
      pkthdr[0] = ((len / 256) + 192U) & 0xff;
      pkthdr[1] = len & 0xffU;
      return string(pkthdr, pkthdr + 2);
   } else {
      unsigned char pkthdr[1];
      pkthdr[0] = len & 0xffU;
      return string(pkthdr, pkthdr + 1);
   }
}

const ::std::string makeGPGPacket(unsigned int pkttype,
                                  const ::std::string &pktdata)
{
   assert(pkttype < 16);
   using ::std::string;
   unsigned char pktdesc[1] = {0xC0U | pkttype};
   return string(pktdesc, pktdesc + 1) + lengthEncode(pktdata.size()) + pktdata;
}

int main(int argc, char *argv[])
{
   ::std::set_terminate(::__gnu_cxx::__verbose_terminate_handler);
   if (argc != 2)
   {
      fprintf(stderr, "Usage: %s <exp>\n"
              "\tThe prime found will be a maximum of 2^exp - 1\n", argv[0]);
      return 1;
   }
   else
   {
      using ::std::string;
      unsigned long e = strtoul(argv[1], NULL, 10);
      Integer p;
      generateRSAPrime(p, (e + 7) / 8, false);
      Integer q;
      generateRSAPrime(q, (e + 7) / 8, false);
//       print_int("prime2", prime2);
      {
         int cmp = mpz_cmp(p.getNum(), q.getNum());
         if(  cmp > 0  ){
            mpz_swap(p.getNum(), q.getNum());
         } else if(  cmp == 0  ){
            ::std::cerr << "Primes are equal?!\n";
            return 1;
         }
      }
      ::std::cerr << "p == " << p << '\n';
      ::std::cerr << "q == " << q << '\n';
      Integer n;
      mpz_mul(n.getNum(), p.getNum(), q.getNum());
      if(  mpz_probab_prime_p(n.getNum(), 70) != 0  ){
         ::std::cerr << "n not composite?!\n";
      }
      Integer t;
      {
         Integer p_1;
         mpz_sub_ui(p_1.getNum(), p.getNum(), 1);
         Integer q_1;
         mpz_sub_ui(q_1.getNum(), q.getNum(), 1);
         mpz_lcm(t.getNum(), p_1.getNum(), q_1.getNum());
      }
      Integer three(3LU);
      Integer d3;
      {
         int res = mpz_invert(d3.getNum(), three.getNum(), t.getNum());
         if(  res == 0  ){
            throw runtime_error("The impossible happened, there is no "
                                "inverse for 3");
         }
      }
      Integer five(5LU);
      Integer d5;
      {
         int res = mpz_invert(d5.getNum(), five.getNum(), t.getNum());
         if(  res == 0  ){
            throw runtime_error("The impossible happened, there is no "
                                "inverse for 5");
         }
      }
      {
         Integer test(3279491169UL);
         Integer enc;
         Integer result;
         mpz_powm(enc.getNum(), test.getNum(), three.getNum(), n.getNum());
         mpz_powm(result.getNum(), enc.getNum(), d3.getNum(), n.getNum());
         ::std::cerr << "  test == " << test << '\n'
                     << "   enc == " << enc << '\n'
                     << "result == " << result << '\n';
         mpz_powm(enc.getNum(), test.getNum(), five.getNum(), n.getNum());
         mpz_powm(result.getNum(), enc.getNum(), d5.getNum(), n.getNum());
         ::std::cerr << "  test == " << test << '\n'
                     << "   enc == " << enc << '\n'
                     << "result == " << result << '\n';
      }
      Integer u;
      {
         int res = mpz_invert(u.getNum(), p.getNum(), q.getNum());
         if(  res == 0  ){
            throw runtime_error("Two primes, and no multiplicative inverse?!");
         }
      }
      string sec_key_same = asMPI(p) + asMPI(q) + asMPI(u);
      static const char zeroary[1] = { '\0' };
      string zero(zeroary, zeroary + 1);
      {
         string pubkey("\x04\x3b\x8a\x2b\xc3\x03");
         pubkey += asMPI(n);
         pubkey += asMPI(three);
         string seckeys = asMPI(d3) + sec_key_same;
         {
            int cksum = 0;
            for(  string::iterator i = seckeys.begin();
                  i != seckeys.end();
                  ++i
            ){
               cksum += static_cast<unsigned char>(*i);
            }
            seckeys += static_cast<unsigned char>((cksum >> 8) & 0xffU);
            seckeys += static_cast<unsigned char>(cksum & 0xffU);
         }
         ::std::cout << makeGPGPacket(5, pubkey + zero + seckeys);
      }
      ::std::cout << makeGPGPacket(13, "Eric Mathew Hopper "
                                   "(silly test key) <hopper@omnifarious.org>");
      {
         string pubkey("\x04\x3b\x8a\x2b\xc3\x02");
         pubkey += asMPI(n);
         pubkey += asMPI(five);
         string seckeys = asMPI(d5) + sec_key_same;
         {
            int cksum = 0;
            for(  string::iterator i = seckeys.begin();
                  i != seckeys.end();
                  ++i
            ){
               cksum += static_cast<unsigned char>(*i);
            }
            seckeys += static_cast<unsigned char>((cksum >> 8) & 0xffU);
            seckeys += static_cast<unsigned char>(cksum & 0xffU);
         }
         ::std::cout << makeGPGPacket(7, pubkey + zero + seckeys);
      }
   }
   return 0;
}
