#ifndef _EHCRYPT_AES_CTR_H_  // -*-c++-*-

#define _EHCRYPT_AES_CTR_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#include "AES256.h"
#include "cryptotypes.h"
#include <stdint.h>
#include <cstddef>

namespace eh {
namespace pract_crypto {

class AES_CTR
{
 public:
   AES_CTR();

   void setKey(const octet_string &key);

   void setCounterInitial(const octet_string &ctr_start);
   void setCounterUpper(uint64_t upper_half) {
      upper_ = upper_half;
      counterToData();
   }
   void setCounterLower(uint64_t lower_half) {
      lower_ = lower_half;
      counterToData();
   }
   uint64_t getCounterUpper() const {
      return upper_;
   }
   uint64_t getCounterLower() const {
      return lower_;
   }

   const octet_string getBlocks(::std::size_t n = 1);

 private:
   uint8_t counter_data_[16];
   AES256 aes_;
   uint64_t upper_;
   uint64_t lower_;
   uint64_t base_upper_;
   uint64_t base_lower_;

   void counterToData();
};

} // namespace pract_crypto
} // namespace eh

#endif
