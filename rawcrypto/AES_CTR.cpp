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

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

#ifdef __GNUG__
#  pragma implementation "AES_CTR.h"
#endif

#include "AES_CTR.h"
#include <stdexcept>
#include <cstring>
#include <cassert>

namespace eh {
namespace pract_crypto {

namespace {
inline uint64_t fromBytes(const uint8_t bytes[8])
{
   return uint64_t(bytes[0]) << 56 |
      uint64_t(bytes[1]) << 48 |
      uint64_t(bytes[2]) << 40 |
      uint64_t(bytes[3]) << 32 |
      uint64_t(bytes[4]) << 24 |
      uint64_t(bytes[5]) << 16 |
      uint64_t(bytes[6]) << 8 |
      uint64_t(bytes[7]);
}

inline void incrementCounters(uint8_t counter_data[16], uint64_t &upper, uint64_t &lower)
{
   if(  ++lower == 0  ){
      ++upper;
   }
   int i = 16;
   while(  i > 0  ){
      --i;
      if(  ++(counter_data[i]) != 0  ){
         break;
      }
   }
}
}

AES_CTR::AES_CTR()
     : upper_(0), lower_(0), base_upper_(0), base_lower_(0)
{
   counterToData();
}

void AES_CTR::setKey(const octet_string &key)
{
   if(  key.size() < 32  ){
      throw ::std::domain_error("The key value must be at least 32 bytes long.");
   } else {
      aes_.setKey(key.data());
   }
}

void AES_CTR::setCounterInitial(const octet_string &ctr_start)
{
   if(  ctr_start.size() < 16  ){
      throw ::std::domain_error("The initial counter must be at least 16 bytes long.");
   } else {
      base_upper_ = fromBytes(reinterpret_cast<const uint8_t *>(ctr_start.data()));
      base_lower_ = fromBytes(reinterpret_cast<const uint8_t *>(ctr_start.data() + 8));
      counterToData();
   }
}

const octet_string AES_CTR::getBlocks(::std::size_t n)
{
#ifndef NDEBUG
   const uint64_t old_lower = lower_;
   const ::std::size_t orig_n = n;
#endif
   octet_string retval;
   if(  n > 0  ){
      char enc_out[64];
      while(  n >= 4  ){
         aes_.encrypt(counter_data_, enc_out);
         incrementCounters(counter_data_, upper_, lower_);
         aes_.encrypt(counter_data_, enc_out + 16);
         incrementCounters(counter_data_, upper_, lower_);
         aes_.encrypt(counter_data_, enc_out + 32);
         incrementCounters(counter_data_, upper_, lower_);
         aes_.encrypt(counter_data_, enc_out + 48);
         incrementCounters(counter_data_, upper_, lower_);
         n -= 4;
         retval += octet_string(enc_out, enc_out + 64);
      }
      int end = 0;
      switch(  n  ){
       case 3:
         aes_.encrypt(counter_data_, enc_out + end);
         incrementCounters(counter_data_, upper_, lower_);
         end += 16;
       case 2:
         aes_.encrypt(counter_data_, enc_out + end);
         incrementCounters(counter_data_, upper_, lower_);
         end += 16;
       case 1:
         aes_.encrypt(counter_data_, enc_out + end);
         incrementCounters(counter_data_, upper_, lower_);
         end += 16;
         retval += octet_string(enc_out, enc_out + end);
         break;
       case 0:
         break;
       default:
         assert(0 && "Impossible case!");
      }
   }
#ifndef NDEBUG
   {
      uint8_t check[16];
      ::std::memcpy(check, counter_data_, 16);
      counterToData();
      assert(::std::memcmp(check, counter_data_, 16) == 0);
   }
#endif
   assert(lower_ == (old_lower + orig_n));
   return retval;
}

void AES_CTR::counterToData()
{
   uint64_t lower = base_lower_ + lower_;
   uint64_t upper = base_upper_ + upper_ + ((lower < lower_) ? 1 : 0);
   counter_data_[0] = (upper >> 56) & 0xffU;
   counter_data_[1] = (upper >> 48) & 0xffU;
   counter_data_[2] = (upper >> 40) & 0xffU;
   counter_data_[3] = (upper >> 32) & 0xffU;
   counter_data_[4] = (upper >> 24) & 0xffU;
   counter_data_[5] = (upper >> 16) & 0xffU;
   counter_data_[6] = (upper >> 8) & 0xffU;
   counter_data_[7] = upper & 0xffU;
   counter_data_[8] = (lower >> 56) & 0xffU;
   counter_data_[9] = (lower >> 48) & 0xffU;
   counter_data_[10] = (lower >> 40) & 0xffU;
   counter_data_[11] = (lower >> 32) & 0xffU;
   counter_data_[12] = (lower >> 24) & 0xffU;
   counter_data_[13] = (lower >> 16) & 0xffU;
   counter_data_[14] = (lower >> 8) & 0xffU;
   counter_data_[15] = lower & 0xffU;
}

} // namespace pract_crypto
} // namespace eh
