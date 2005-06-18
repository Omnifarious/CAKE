#include "RawRSAPrivate.h"
#include "RawRSAPublic.h"
#include "AES_CTR.h"
#include "SHA2_256.h"
#include "SHA2_384.h"
#include "SHA2_512.h"
#include "PRNG.h"
#include <boost/python.hpp>
#include <stdint.h>

namespace {

template <typename HashClass>
class PyHashClass {
 private:
   typedef typename ::boost::python::str str_t;
   typedef typename ::eh::pract_crypto::octet_string octet_string_t;

 public:
   PyHashClass() { }
   explicit PyHashClass(str_t s)
        : hash_(reinterpret_cast<uint8_t *>(PyString_AsString(s.ptr())),
                PyString_Size(s.ptr()))
   {
   }

   void update(str_t s) {
      hash_.update(reinterpret_cast<uint8_t *>(PyString_AsString(s.ptr())),
                   PyString_Size(s.ptr()));
   }
   const octet_string_t getDigest() const { return hash_.getDigest(); }
   const octet_string_t getHexDigest() const { return hash_.getHexDigest(); }

   static ::std::size_t digestSize() { return HashClass::digestSize(); }
   static ::std::size_t internalBlockSize() { return HashClass::internalBlockSize(); }

 private:
   HashClass hash_;
};

inline ::std::size_t hashBlockSize()
{
   return 1;
}

class PyPRNG : public ::eh::pract_crypto::PRNG,
               public ::boost::python::wrapper< ::eh::pract_crypto::PRNG>
{
   typedef ::std::size_t size_t;
   typedef ::eh::pract_crypto::octet_string octet_string;
 public:
   virtual ~PyPRNG() { }

   virtual size_t seedSize() const {
      return this->get_override("_get_seedSize")();
   }
   virtual void seed(const octet_string &theseed) {
      this->get_override("seed")(theseed);
   }
   virtual size_t completeSeedSize() const {
      using ::boost::python::override;
      if (override f = this->get_override("_get_completeSeedSize")) {
         return this->get_override("_get_completeSeedSize")();
      } else {
         return PRNG::completeSeedSize();
      }
   }
   virtual void completeSeed(const octet_string &theseed) {
      using ::boost::python::override;
      if (override f = this->get_override("completeSeed")) {
         this->get_override("completeSeed")(theseed);
      } else {
         PRNG::completeSeed(theseed);
      }
   }
   virtual const octet_string getRandomOctets(size_t num_octets) {
      return this->get_override("getRandomOctets")(num_octets);
   }
};

}

BOOST_PYTHON_MODULE(pract_crypto)
{
   using namespace boost::python;
   using namespace eh::pract_crypto;

   class_<RawRSAPrivate, ::boost::noncopyable>(
      "RawRSAPrivate", init<const ::std::string &, const ::std::string &>()
      )
      .add_property("keybits", &RawRSAPrivate::keyBits)
      .add_property("p", &RawRSAPrivate::getP)
      .add_property("q", &RawRSAPrivate::getQ)
      .add_property("n", &RawRSAPrivate::getN)
      .add_property("signD", &RawRSAPrivate::getSignD)
      .add_property("decryptD", &RawRSAPrivate::getDecryptD)
      .def("createSignature", &RawRSAPrivate::createSignature)
      .def("decryptData", &RawRSAPrivate::decryptData)
      .def("newPublic", &RawRSAPrivate::newPublic,
           return_value_policy<manage_new_object>())
      .def("newRandomKey", &RawRSAPrivate::newRandomKey,
           return_value_policy<manage_new_object>())
      .staticmethod("newRandomKey")
     ;

   class_<RawRSAPublic, ::boost::noncopyable>(
      "RawRSAPublic",init<const ::std::string &>()
      )
      .add_property("keybits", &RawRSAPublic::keyBits)
      .add_property("n", &RawRSAPublic::getN)
      .add_property("signE", &RawRSAPublic::getSignE)
      .add_property("encryptE", &RawRSAPublic::getEncryptE)
      .def("decryptSignature", &RawRSAPublic::decryptSignature)
      .def("encryptData", &RawRSAPublic::encryptData)
      ;

   class_<AES_CTR, ::boost::noncopyable>("AES_CTR")
      .def("setKey", &AES_CTR::setKey)
      .def("setCounterInitial", &AES_CTR::setCounterInitial)
      .def("getBlocks", &AES_CTR::getBlocks)
      .add_property("counter_lower", &AES_CTR::getCounterLower,
                    &AES_CTR::setCounterLower)
      .add_property("counter_upper", &AES_CTR::getCounterUpper,
                    &AES_CTR::setCounterUpper)
      ;

   class_<PyHashClass<SHA2_256> >(
      "SHA2_256", init< optional< ::boost::python::str> >()
      )
      .def(init<const PyHashClass<SHA2_256> &>())
      .def("update", &PyHashClass<SHA2_256>::update)
      .def("digest", &PyHashClass<SHA2_256>::getDigest)
      .def("hexdigest", &PyHashClass<SHA2_256>::getHexDigest)
      .add_static_property("digestsize", &PyHashClass<SHA2_256>::digestSize)
      .add_static_property("digest_size", &PyHashClass<SHA2_256>::digestSize)
      .add_static_property("blocksize", &hashBlockSize)
      .add_static_property("internal_blocksize",
                           &PyHashClass<SHA2_256>::internalBlockSize)
      ;

   class_<PyHashClass<SHA2_384> >(
      "SHA2_384", init< optional< ::boost::python::str> >()
      )
      .def(init<const PyHashClass<SHA2_384> &>())
      .def("update", &PyHashClass<SHA2_384>::update)
      .def("digest", &PyHashClass<SHA2_384>::getDigest)
      .def("hexdigest", &PyHashClass<SHA2_384>::getHexDigest)
      .add_static_property("digestsize", &PyHashClass<SHA2_384>::digestSize)
      .add_static_property("digest_size", &PyHashClass<SHA2_384>::digestSize)
      .add_static_property("blocksize", &hashBlockSize)
      .add_static_property("internal_blocksize",
                           &PyHashClass<SHA2_384>::internalBlockSize)
      ;

   class_<PyHashClass<SHA2_512> >(
      "SHA2_512", init< optional< ::boost::python::str> >()
      )
      .def(init<const PyHashClass<SHA2_512> &>())
      .def(init<PyHashClass<SHA2_512> >())
      .def("update", &PyHashClass<SHA2_512>::update)
      .def("digest", &PyHashClass<SHA2_512>::getDigest)
      .def("hexdigest", &PyHashClass<SHA2_512>::getHexDigest)
      .add_static_property("digestsize", &PyHashClass<SHA2_512>::digestSize)
      .add_static_property("digest_size", &PyHashClass<SHA2_512>::digestSize)
      .add_static_property("blocksize", &hashBlockSize)
      .add_static_property("internal_blocksize",
                           &PyHashClass<SHA2_512>::internalBlockSize)
      ;

   class_<PyPRNG, ::boost::noncopyable>("PRNG")
      .def("_get_seedSize", &PyPRNG::seedSize)
      .def("seed", &PyPRNG::seed)
      .def("_get_completeSeedSize", &PyPRNG::completeSeedSize)
      .def("completeSeed", &PyPRNG::completeSeed)
      .def("getRandomOctets", &PyPRNG::getRandomOctets)
      .add_property("seedsize", &PyPRNG::seedSize)
      .add_property("compelte_seedsize", &PyPRNG::completeSeedSize)
      ;
}
