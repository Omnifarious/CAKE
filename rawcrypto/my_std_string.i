//
// SWIG typemaps for std::string
// Luigi Ballabio
// Apr 8, 2002
//
// Python implementation
//
// (Eric Hopper) - I've modified this a bit, incorporating the changes from SWIG
// 1.3.20 to deal with the fact that STL strings have an associated length, and
// can contain '\0' characters.

// ------------------------------------------------------------------------
// std::string is typemapped by value
// This can prevent exporting methods which return a string
// in order for the user to modify it.
// However, I think I'll wait until someone asks for it...
// ------------------------------------------------------------------------

#if SWIG_VERSION < 0x010319
#error This may not work with SWIG versions < 1.3.19
#endif

%include exception.i

%{
#include <string>
%}

namespace std {

    class string;

    /* Overloading check */

    %typemap(typecheck) string = char *;
    %typemap(typecheck) const string & = char *;

    %typemap(in) string {
        if (PyString_Check($input))
            $1 = ::std::string(PyString_AsString($input),
                             PyString_Size($input));
        else
            SWIG_exception(SWIG_TypeError, "string expected");
    }

    %typemap(in) const string & (::std::string temp) {
        if (PyString_Check($input)) {
            temp = ::std::string(PyString_AsString($input),
                               PyString_Size($input));
            $1 = &temp;
        } else {
            SWIG_exception(SWIG_TypeError, "string expected");
        }
    }

    %typemap(out) string {
        $result = PyString_FromStringAndSize($1.data(),$1.size());
    }

    %typemap(out) const string & {
        $result = PyString_FromStringAndSize($1->data(),$1->size());
    }

#if SWIG_VERSION < 0x010320
    %typemap(inv) string, const string, const string & {
       $input =  PyString_FromStringAndSize($1_name.data(), $1_name.size());
     }

    %typemap(outv) string, const string {
        if (PyString_Check($input))
            $result = ::std::string(PyString_AsString($input),
                                    PyString_Size($input));
        else
            throw SWIG_DIRECTOR_TYPE_MISMATCH("string expected");
    }

    %typemap(outv) string & (::std::string temp),
                   const string & (::std::string temp) {
       this_code ++ is in error;
    }
#else
    %typemap(directorin) string, const string, const string & {
       $input =  PyString_FromStringAndSize($1_name.data(), $1_name.size());
     }

    %typemap(directorout) string, const string {
        if (PyString_Check($input))
            $result = ::std::string(PyString_AsString($input),
                                    PyString_Size($input));
        else
            throw Swig::DirectorTypeMismatchException("string expected");
    }

    %typemap(directorout) string & (::std::string temp),
                   const string & (::std::string temp) {
       this_code ++ is in error;
    }
#endif

}
