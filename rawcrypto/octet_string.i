// $Id$
// $URL$

// Python typically uses strings as buffers, which is a perfectly
// reasonable and logical thing to do if the characters in your strings
// have no special significance to the string handling functions.  As
// luck would have it, C++ has types like that too.  Here is defined a
// nice translation between the two.

%include my_std_string_1_3_19.i

%apply unsigned long { ::std::size_t, std::size_t }
%apply std::string { octet_string }
%apply const std::string & { const octet_string & }

// %typemap(in) octet_string (octet_string) {
//    $1.assign(PyString_AsString($input), PyString_Size($input));
// }
// 
// %typemap(in) const_oct_ref (octet_string otmp) {
//    otmp.assign(PyString_AsString($input), PyString_Size($input));
//    $1 = &otmp;
// }
// 
// %typemap(out) octet_string {
//    $result = PyString_FromStringAndSize($1.data(), $1.size());
// }
// 
// %typemap(inv) const_oct_ref theseed {
//    $input = PyString_FromStringAndSize(theseed.data(), theseed.size());
// }

// %typemap(in) octet_string %{
//    $1.assign(PyString_AsString($input), PyString_Size($input));
// %}

// %typemap(in) const_oct & (octet_string otmp) %{
//    otmp.assign(PyString_AsString($input), PyString_Size($input));
//    $1 = &otmp;
// %}

// %typemap(out) octet_string %{
//    $result = PyString_FromStringAndSize($1.data(), $1.size());
// %}

// %typemap(inv) const_oct & (octet_string os_arg) %{
//    $input = PyString_FromStringAndSize($1_name.data(), $1_name.size());
// %}

// %typemap(outv) octet_string (octet_string osout) %{
//    $result.assign(PyString_AsString($input), PyString_Size($input));
// %}
