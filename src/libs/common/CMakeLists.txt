add_library (mulecommon STATIC
	FileFunctions.cpp
	Format.cpp
	MD5Sum.cpp
	MuleDebug.cpp
	Path.cpp
	SHA256Sum.cpp
	strerror_r.c
	StringFunctions.cpp
	TextFile.cpp
)

target_include_directories (mulecommon
	PRIVATE ${amule_BINARY_DIR}
	PRIVATE ${CMAKE_SOURCE_DIR}/src
)

target_link_libraries (mulecommon
	PUBLIC wxWidgets::BASE
	PRIVATE CRYPTOPP::CRYPTOPP
)

if (HAVE_BFD)
	target_link_libraries (mulecommon
		PUBLIC ${BFD_LIBRARY}
	)
endif()
