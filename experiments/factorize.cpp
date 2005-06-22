#include "GMPInteger.h"
#include <iostream>
#include <gmp.h>
#include <cstdlib>

int main(int argc, char *argv[])
{
   using ::std::cout;
   using ::std::cerr;
   using ::eh::gmp::Integer;

   Integer num_to_factor;
   {
      bool read_num_ok = false;

      if (argc == 2) {
         if (mpz_set_str(num_to_factor.n(), argv[1], 10) == 0) {
            if (mpz_cmp_ui(num_to_factor.n(), 0) >= 0) {
               read_num_ok = true;
            }
         }
      }
      if (!read_num_ok) {
         cerr << "Usage: " << argv[0] << " <number to prime factorize>\n";
         return 1;
      }
   }
   if (mpz_cmp_ui(num_to_factor.n(), 1) <= 0) {
      cout << argv[1] << "\n";
      return 0;
   }

   {
      Integer prime(2UL);
      unsigned long num_factors = mpz_remove(num_to_factor.n(),
                                             num_to_factor.n(), prime.n());
      while (num_factors--) {
         cout << "2\n";
      }
      mpz_set_ui(prime.n(), 1);
      bool match_last = true;
      while (mpz_cmp_ui(num_to_factor.n(), 1) > 0) {
         if (match_last && mpz_probab_prime_p(num_to_factor.n(), 70)) {
            mpz_set(prime.n(), num_to_factor.n());
         } else {
            mpz_add_ui(prime.n(), prime.n(), 2);
         }
         num_factors = mpz_remove(num_to_factor.n(),
                                  num_to_factor.n(), prime.n());
         if (num_factors > 0) {
            char *s = mpz_get_str(NULL, 10, prime.n());
            while (num_factors--) {
               cout << s << "\n";
            }
            ::std::free(s);
         }
      }
   }
   return 0;
}
