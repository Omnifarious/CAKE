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
