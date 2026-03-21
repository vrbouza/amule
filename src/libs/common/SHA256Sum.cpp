//
// This file is part of the aMule Project.
//
// Copyright (c) 2003-2011 aMule Team ( admin@amule.org / http://www.amule.org )
//
// Any parts of this program derived from the xMule, lMule or eMule project,
// or contributed by third-party developers are copyrighted by their
// respective authors.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301, USA
//

#include "SHA256Sum.h"
#include "CryptoPP_Inc.h"

#include <cstring>
#include <iomanip>
#include <sstream>

#ifdef USE_WX_EXTENSIONS
#include "StringFunctions.h"
#endif


SHA256Sum::SHA256Sum()
{
	memset(m_digest, 0, sizeof(m_digest));
}

SHA256Sum::SHA256Sum(const std::string& src)
{
	Compute(reinterpret_cast<const unsigned char*>(src.data()), src.size());
}

#ifdef USE_WX_EXTENSIONS
SHA256Sum::SHA256Sum(const wxString& src)
{
	std::string utf8(unicode2UTF8(src));
	Compute(reinterpret_cast<const unsigned char*>(utf8.data()), utf8.size());
}

wxString SHA256Sum::GetHash() const
{
	return char2unicode(GetHashSTL().c_str());
}
#endif

std::string SHA256Sum::GetHashSTL() const
{
	std::ostringstream oss;
	oss << std::hex << std::setfill('0');
	for (int i = 0; i < 32; ++i) {
		oss << std::setw(2) << static_cast<unsigned int>(m_digest[i]);
	}
	return oss.str();
}

void SHA256Sum::Compute(const unsigned char *data, size_t len)
{
	CryptoPP::SHA256 sha;
	sha.CalculateDigest(m_digest, data, len);
}

// File_checked_for_headers
