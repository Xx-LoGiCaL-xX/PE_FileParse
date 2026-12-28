#include "peparse.h"
#include <cstring>




int wmain(int argc, const PWCHAR argv[])
{
	LPCWSTR filePath = NULL;
	HANDLE hFile = INVALID_HANDLE_VALUE;
	HANDLE hFileMap = NULL;
	LPVOID lpBaseAddress = NULL;
	PIMAGE_DOS_HEADER dosHeader = NULL;
	WORD magic_bytes = NULL;
	PIMAGE_NT_HEADERS64 ntHeaders64 = NULL;
	PIMAGE_NT_HEADERS32 ntHeaders32 = NULL;
	LPVOID ntHeaders = NULL;
	PIMAGE_SECTION_HEADER sectHeaders = NULL;
	PIMAGE_FILE_HEADER fileHeader = NULL;
	DWORD nameFileOffset = NULL;
	DWORD importTblOffset = NULL;
	PIMAGE_IMPORT_DESCRIPTOR importDescriptor = NULL;


	if (argc < 2) {
		wprintf_s(L"\nUsage: .\\PE_FileParser.exe \"[filepath]\"\n\n");
		goto cleanup;
	} else {
		filePath = argv[1];
	}
	
	hFile = ::CreateFileW(
		filePath,
		GENERIC_READ, 
		FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		NULL,
		OPEN_EXISTING, 
		FILE_ATTRIBUTE_READONLY, 
		NULL
	);

	if (hFile == INVALID_HANDLE_VALUE) {
		wprintf_s(L"\n\033[31mInvalid File.\033[0m\n");
		goto cleanup;
	}
	

	hFileMap = ::CreateFileMappingW(
		hFile,
		NULL,
		PAGE_READONLY,
		0,
		0,
		NULL
	);

	if (hFileMap == NULL)
		goto cleanup;

	lpBaseAddress = ::MapViewOfFile(
		hFileMap,
		FILE_MAP_READ,
		0,
		0,
		0
	);

	if (lpBaseAddress == NULL)
		goto cleanup;

	// Obtain DOS Header
	dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(lpBaseAddress);
	if (dosHeader == NULL)
		goto cleanup;


	// Obtain NT Headers (File + Optional headers)
	ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(
		reinterpret_cast<PBYTE>(lpBaseAddress) + dosHeader->e_lfanew
	);
	if (ntHeaders == NULL) {
		wprintf_s(L"\n\033[31mInvalid NT Headers.\033[0m");
		goto cleanup;
	}
	else {
		// Obtain magic bytes to determine if x86 or x86-64 using 0x18
		// offset from beginning of ntHeaders.
		magic_bytes = *reinterpret_cast<const WORD*>(reinterpret_cast<LPCBYTE>(ntHeaders) + 0x18);
		if (!PrintFileFormatArchitecture(dosHeader, magic_bytes)) {
			wprintf_s(L"\n\033[31mError printing file format.\033[0m");
			goto cleanup;
		}

		// set ntHeaders accordingly
		if (magic_bytes == 0x20B) {
			ntHeaders64 = reinterpret_cast<PIMAGE_NT_HEADERS64>(
				reinterpret_cast<PBYTE>(lpBaseAddress) + dosHeader->e_lfanew
				);
		}
		else if (magic_bytes == 0x10B) {
			ntHeaders32 = reinterpret_cast<PIMAGE_NT_HEADERS32>(
				reinterpret_cast<PBYTE>(lpBaseAddress) + dosHeader->e_lfanew
				);
		}
		else {
			wprintf_s(L"Error parsing file architecture.\n");
			goto cleanup;
		}

	}

	
	// set sectHeaders, nameFileOffset, 
	// and importDescriptor variables.
	if (magic_bytes == 0x20B) {  // x86-64 architecture
		sectHeaders = reinterpret_cast<PIMAGE_SECTION_HEADER>(ntHeaders64 + 1);

		if (sectHeaders == NULL)
			goto cleanup;

		// Obtain Import Table Offset and ...
		importTblOffset = GetImportDirectoryOffset(ntHeaders, magic_bytes);

		if (importTblOffset != NULL) {
			nameFileOffset = RvaToOffset(sectHeaders, ntHeaders64->FileHeader.NumberOfSections, ntHeaders64->OptionalHeader.SizeOfHeaders, importTblOffset);

			// set importDescriptor ...
			importDescriptor = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(
				reinterpret_cast<PBYTE>(lpBaseAddress) + nameFileOffset
				);
			if (importDescriptor == NULL)
				goto cleanup;

		}
	}
	else {   // x86 architecture
		sectHeaders = reinterpret_cast<PIMAGE_SECTION_HEADER>(ntHeaders32 + 1);

		if (sectHeaders == NULL)
			goto cleanup;

		// Obtain Import Table Offset and ...
		importTblOffset = GetImportDirectoryOffset(ntHeaders, magic_bytes);

		if (importTblOffset != NULL) {
			nameFileOffset = RvaToOffset(sectHeaders, ntHeaders32->FileHeader.NumberOfSections, ntHeaders32->OptionalHeader.SizeOfHeaders, importTblOffset);

			// set importDescriptor.
			importDescriptor = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(
				reinterpret_cast<PBYTE>(lpBaseAddress) + nameFileOffset
				);
			if (importDescriptor == NULL)
				goto cleanup;

		}
	}


	// ... print headers info
	PrintDosHeader(dosHeader);
	PrintFileHeader(ntHeaders, magic_bytes);
	PrintOptionalHeader(ntHeaders, magic_bytes);

	if (magic_bytes == 0x20B) {   // x64 architecture
		PrintSectionHeaders(sectHeaders, ntHeaders64->FileHeader.NumberOfSections);

		if(importDescriptor)
			PrintImportDescriptors(importDescriptor, lpBaseAddress, sectHeaders, ntHeaders64->FileHeader.NumberOfSections, ntHeaders64->OptionalHeader.SizeOfHeaders);
	}
	else {  // x86-64 architecture
		PrintSectionHeaders(sectHeaders, ntHeaders32->FileHeader.NumberOfSections);

		if (importDescriptor)
			PrintImportDescriptors(importDescriptor, lpBaseAddress, sectHeaders, ntHeaders32->FileHeader.NumberOfSections, ntHeaders32->OptionalHeader.SizeOfHeaders);
	}

	
cleanup:  

	// Unmap view of file
	if (lpBaseAddress != NULL)
		::UnmapViewOfFile(lpBaseAddress);

	if (hFileMap != NULL)
		::CloseHandle(hFileMap);

	if (hFile != NULL && hFile != INVALID_HANDLE_VALUE)
		::CloseHandle(hFile);


	return 0;


}
