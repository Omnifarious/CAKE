// $Id$
// $URL$

// Python typically uses strings as buffers, which is a perfectly
// reasonable and logical thing to do if the characters in your strings
// have no special significance to the string handling functions.  As
// luck would have it, C++ has types like that too.  Here is defined a
// nice translation between the two.

typedef const octet_string &const_oct_ref;

%typemap(in) octet_string (octet_string) {
   $1.assign(PyString_AsString($input), PyString_Size($input));
}

%typemap(in) const_oct_ref (octet_string otmp) {
   otmp.assign(PyString_AsString($input), PyString_Size($input));
   $1 = &otmp;
}

%typemap(out) octet_string {
   $result = PyString_FromStringAndSize($1.data(), $1.size());
}
