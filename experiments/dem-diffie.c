#include <gmp.h>
#include <stdio.h>
#include <assert.h>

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
   if (argc != 5)
   {
      fprintf(stderr, "Usage: %s <g> <p> <a> <b>\n");
      return 1;
   }
   else
   {
      mpz_t g, p, a, b;
      int err = 0;
      err = err || (mpz_init_set_str(g, argv[1], 10) != 0);
      err = err || (mpz_init_set_str(p, argv[2], 10) != 0);
      err = err || (mpz_init_set_str(a, argv[3], 10) != 0);
      err = err || (mpz_init_set_str(b, argv[4], 10) != 0);
      assert(!err);
      err = err || print_int("g", g);
      err = err || print_int("p", p);
      err = err || print_int("a", a);
      err = err || print_int("b", b);
      assert(!err);
      {
         mpz_t puba, pubb;
         mpz_init(puba);
         mpz_init(pubb);
         mpz_powm(puba, g, a, p);
         mpz_powm(pubb, g, b, p);
         err = err || print_int("g^a % p", puba);
         err = err || print_int("g^b % p", pubb);
         assert(!err);
         {
            mpz_t seca, secb;
            mpz_init(seca);
            mpz_init(secb);
            mpz_powm(seca, pubb, a, p);
            mpz_powm(secb, puba, b, p);
            err = err || print_int("((g^b) % p)^a % p", seca);
            err = err || print_int("((g^a) % p)^b % p", secb);
            assert(!err);
         }
      }
   }
   return 0;
}
