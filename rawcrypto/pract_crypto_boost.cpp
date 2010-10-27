#include "RawRSAPrivate.h"
#include "RawRSAPublic.h"
#include "AES_CTR.h"
#include "PRNG.h"
#include <boost/python.hpp>
#include <stdint.h>

namespace {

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
