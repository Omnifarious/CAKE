#ifndef _EHCRYPTO_CompileTimeAssert_H_  // -*-c++-*-

#define _EHCRYPTO_CompileTimeAssert_H_

#ifdef __GNUG__
#  pragma interface
#endif

/* $Id$
 * $URL$
 */

// For a log, see svn-ChangeLog.txt

namespace eh {

//! Lifted from Modern C++ Design.
template <bool> struct CompileTimeAssert
{
   //! A cnstructor that will except any of the ERROR types created by the macro.
   CompileTimeAssert(...);
};

//! No constructor in this one, so attempts to initialize with ERROR type will fail.
template <> struct CompileTimeAssert<false> { };

} // namespace eh

/** \brief Check some condition the compiler can tell if is true or not.
 * @param expr This must be a compile time constant expresion that evaluates to true or false.
 * @param msg This must be a valid C symbol that describes the error if expr is false.
*/
#define STATIC_CHECK(expr, msg) \
   {\
      class ERROR_##msg {}; \
      ERROR_##msg tmp; \
      (void)sizeof( ::eh::CompileTimeAssert<(expr) != 0>(tmp) );\
   }

#endif
