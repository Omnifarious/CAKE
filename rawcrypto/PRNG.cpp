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

octet_string PRNG::getRandomOctets(size_t num_octets)
{
   if(  num_octets > sizeof(buf)  ){
      return octet_string(buf, buf + sizeof(buf));
   } else {
      return octet_string(buf, buf + num_octets);
   }
}

} // namespace pract_crypto
} // namespace eh
