#include <gmp.h>
#include <stdio.h>
#include <stdlib.h>

static int print_int(const char *name, mpz_t val)
{
   int err = 0;
   printf("%s == ", name);
   err = err || (mpz_out_str(stdout, 10, val) == 0);
   putchar(' ');
   err = err || (mpz_out_str(stdout, 2, val) == 0);
   putchar('\n');
   return err;
}

int main(int argc, char *argv[])
{
   if (argc != 2)
   {
      fprintf(stderr, "Usage: %s <exp>\n"
              "\tThe prime found will be a maximum of 2^exp - 1\n", argv[0]);
      return 1;
   }
   else
   {
      mpz_t p;
      unsigned long e = strtoul(argv[1], NULL, 10);
      mpz_init_set_ui(p, 2);
      mpz_pow_ui(p, p, e);
      mpz_sub_ui(p, p, 1);
      print_int("p", p);
      unsigned int isprime = 0;
      mpz_t p2;
      mpz_init(p2);
      do {
         if (mpz_probab_prime_p(p, 1))
         {
            mpz_sub_ui(p2, p, 1);
            mpz_cdiv_q_ui(p2, p2, 2);
            print_int("p2", p2);
            if (mpz_probab_prime_p(p2, 1))
            {
               print_int("p and p2 may be prime", p);
               if (mpz_probab_prime_p(p, 30) && mpz_probab_prime_p(p2, 30))
               {
                  isprime = 1;
               }
            }
         }
         if (!isprime)
         {
            mpz_sub_ui(p, p, 2);
         }
      } while (!isprime);
      print_int("p", p);
      mpz_clear(p);
      mpz_clear(p2);
   }
   return 0;
}
