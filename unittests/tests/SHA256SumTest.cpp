#include <muleunit/test.h>
#include <common/SHA256Sum.h>

using namespace muleunit;


DECLARE(SHA256Sum)

// NIST test vector: SHA-256("") = e3b0c442...
TEST(SHA256Sum, EmptyString)
{
	SHA256Sum h(std::string(""));
	std::string expected("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
	bool match = (h.GetHashSTL() == expected);
	ASSERT_TRUE(match);
}

// NIST test vector: SHA-256("abc") = ba7816bf...
TEST(SHA256Sum, ABCString)
{
	SHA256Sum h(std::string("abc"));
	std::string expected("ba7816bf8f01cfea414140de5dae2ec73b00361bbef0469f490f4187574f0982");
	bool match = (h.GetHashSTL() == expected);
	ASSERT_TRUE(match);
}

// Two different inputs must produce different hashes
TEST(SHA256Sum, DifferentInputsDifferentHashes)
{
	SHA256Sum h1(std::string("password1"));
	SHA256Sum h2(std::string("password2"));
	bool differ = (h1.GetHashSTL() != h2.GetHashSTL());
	ASSERT_TRUE(differ);
}

// Digest must be 64 hex characters (256 bits = 32 bytes = 64 hex chars)
TEST(SHA256Sum, HashLengthIs64)
{
	SHA256Sum h(std::string("test"));
	bool correctLen = (h.GetHashSTL().size() == 64u);
	ASSERT_TRUE(correctLen);
}

END_DECLARE
