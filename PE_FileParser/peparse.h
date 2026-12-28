#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <cstdio>
#include <windows.h>

// adding #define WIN32_LEAN_AND_MEAN above ^^UP^^ removed removed LPCBYTE data type ...
// yes, "removed" needed to be said twice :)
// ... so redefining it here.
typedef const BYTE* LPCBYTE;


BOOL PrintFileFormatArchitecture(PIMAGE_DOS_HEADER dos_header, WORD magicBytes);
VOID PrintDosHeader(PIMAGE_DOS_HEADER dos_header);
VOID PrintFileHeader(LPVOID ntHeaders, WORD magic_bytes);
VOID PrintOptionalHeader(LPVOID ntHeaders, WORD magic_bytes);
VOID PrintSectionHeaders(PIMAGE_SECTION_HEADER sectHeaders, WORD numberOfSects);
DWORD GetImportDirectoryOffset(PVOID ntHeaders, WORD magic_bytes);
DWORD RvaToOffset(PIMAGE_SECTION_HEADER sectHeaders, WORD numSections, DWORD sizeOfHeaders, DWORD rva);
VOID PrintImportDescriptors(PIMAGE_IMPORT_DESCRIPTOR importDescriptor, LPVOID lpBaseAddress, PIMAGE_SECTION_HEADER sectHeaders, WORD numSections, DWORD sizeOfHeaders);


BOOL PrintFileFormatArchitecture(PIMAGE_DOS_HEADER dos_header, WORD magicBytes)
{
	//check pe file format
	if (dos_header->e_magic != IMAGE_DOS_SIGNATURE)
		return FALSE;


	wprintf_s(L"File Format: PE\n");
	switch (magicBytes) {
		case 0x10B:
			wprintf_s(L"Arch: x86\n");
			break;
		case 0x20B:
			wprintf_s(L"Arch: x86-64\n");
			break;
		default:
			wprintf_s(L"Error parsing PE File. Unknown format.\n");
			return FALSE;
	}

	return TRUE;

}


VOID PrintDosHeader(PIMAGE_DOS_HEADER dos_header)
{
	wprintf_s(L"\n\033[31mDOS Header\033[0m\n----------\n");
	wprintf_s(
		L"Magic number: \033[35m0x%x\033[0m\n"
		L"File address of relocation table : \033[35m0x%x\033[0m\n"
		L"File address of new exe header : \033[35m0x%x\033[0m\n", 
		dos_header->e_magic,
		dos_header->e_lfarlc,
		dos_header->e_lfanew
	);
}


VOID PrintFileHeader(LPVOID ntHeaders, WORD magic_bytes)
{
	if (magic_bytes == 0x20B) {  // x86-64 architecture
		PIMAGE_NT_HEADERS64 temp_ntHeaders64 = reinterpret_cast<PIMAGE_NT_HEADERS64>(ntHeaders);

		wprintf_s(L"\n\n\033[31mFile Header\033[0m\n-----------\n");
		wprintf_s(
			L"Machine: \033[35m0x%x\033[0m\n"
			L"Section Count: \033[35m0x%x\033[0m\n"
			L"ReproCheckSSum: \033[35m0x%x\033[0m\n"
			L"Ptr to Symbol Table: \033[35m0x%x\033[0m\n"
			L"Num. of Symbols: \033[35m0x%x\033[0m\n"
			L"Size of OptionalHeader: \033[35m0x%x\033[0m\n"
			L"Characteristics: \033[35m0x%x\033[0m\n",
			temp_ntHeaders64->FileHeader.Machine,
			temp_ntHeaders64->FileHeader.NumberOfSections,
			temp_ntHeaders64->FileHeader.TimeDateStamp,
			temp_ntHeaders64->FileHeader.PointerToSymbolTable,
			temp_ntHeaders64->FileHeader.NumberOfSymbols,
			temp_ntHeaders64->FileHeader.SizeOfOptionalHeader,
			temp_ntHeaders64->FileHeader.Characteristics
		);
	}
	else {  // x86 architecture
		PIMAGE_NT_HEADERS32 temp_ntHeaders32 = reinterpret_cast<PIMAGE_NT_HEADERS32>(ntHeaders);

		wprintf_s(L"\n\n\033[31mFile Header\033[0m\n-----------\n");
		wprintf_s(
			L"Machine: \033[35m0x%x\033[0m\n"
			L"Section Count: \033[35m0x%x\033[0m\n"
			L"ReproCheckSSum: \033[35m0x%x\033[0m\n"
			L"Ptr to SSymbol Table: \033[35m0x%x\033[0m\n"
			L"Num. of Symbols: \033[35m0x%x\033[0m\n"
			L"Size of OptionalHeader: \033[35m0x%x\033[0m\n"
			L"Characteristics: \033[35m0x%x\033[0m\n",
			temp_ntHeaders32->FileHeader.Machine,
			temp_ntHeaders32->FileHeader.NumberOfSections,
			temp_ntHeaders32->FileHeader.TimeDateStamp,
			temp_ntHeaders32->FileHeader.PointerToSymbolTable,
			temp_ntHeaders32->FileHeader.NumberOfSymbols,
			temp_ntHeaders32->FileHeader.SizeOfOptionalHeader,
			temp_ntHeaders32->FileHeader.Characteristics
		);
	}
	
}

VOID PrintOptionalHeader(LPVOID ntHeaders, WORD magic_bytes)
{
	PIMAGE_NT_HEADERS64 temp_ntHeaders64 = NULL;
	PIMAGE_NT_HEADERS32 temp_ntHeaders32 = NULL;

	// headers set here since it will be needed to print
	// and also toward the end of this exact function (PrintOptionalHeader) 
	// to set the data directories info.
	if(magic_bytes == 0x20B) // x86-64 architecture
		temp_ntHeaders64 = reinterpret_cast<PIMAGE_NT_HEADERS64>(ntHeaders);
	else // x86 architecture
		temp_ntHeaders32 = reinterpret_cast<PIMAGE_NT_HEADERS32>(ntHeaders);


	wprintf_s(L"\n\n\033[31mOptional Header\033[0m\n---------------\n");

	if (magic_bytes == 0x20B) {  // x86-64 architecture
		wprintf_s(
			L"Magic: \033[35m0x%x\033[0m\n"
			L"Linker Ver. (Major): \033[35m0x%x\033[0m\n"
			L"Linker Ver. (Minor): \033[35m0x%x\033[0m\n"
			L"Size of Code: \033[35m0x%x\033[0m\n"
			L"Size of Initialized Data: \033[35m0x%x\033[0m\n"
			L"Size of Uninitialized Data: \033[35m0x%x\033[0m\n"
			L"Entry Point: \033[35m0x%x\033[0m\n"
			L"Base of Code: \033[35m0x%x\033[0m\n"
			L"Image Base: \033[35m0x%llx\033[0m\n"
			L"Section Alignment: \033[35m0x%x\033[0m\n"
			L"File Alignment: \033[35m0x%x\033[0m\n"
			L"OS Ver. (Major): \033[35m0x%x\033[0m\n"
			L"OS Ver. (Minor): \033[35m0x%x\033[0m\n"
			L"OS Image Ver. (Major): \033[35m0x%x\033[0m\n"
			L"OS Image Ver. (Minor): \033[35m0x%x\033[0m\n"
			L"Subsystem Ver. (Major): \033[35m0x%x\033[0m\n"
			L"Subsystem Ver. (Minor): \033[35m0x%x\033[0m\n"
			L"Win32 Version Value: \033[35m0x%x\033[0m\n"
			L"Size of Image: \033[35m0x%x\033[0m\n"
			L"Size of Headers: \033[35m0x%x\033[0m\n"
			L"Checksum: \033[35m0x%x\033[0m\n"
			L"Subsystem: \033[35m0x%x\033[0m\n"
			L"DLL Characteristics: \033[35m0x%x\033[0m\n"
			L"Size of Stack Reserve: \033[35m0x%llx\033[0m\n"
			L"Size of Stack Commit: \033[35m0x%llx\033[0m\n"
			L"Size of Heap Reserve: \033[35m0x%llx\033[0m\n"
			L"Size of Heap Commit: \033[35m0x%llx\033[0m\n"
			L"Loader Flags: \033[35m0x%x\033[0m\n"
			L"Number of RVAs and : \033[35m0x%x\033[0m\n",
			temp_ntHeaders64->OptionalHeader.Magic,
			temp_ntHeaders64->OptionalHeader.MajorLinkerVersion,
			temp_ntHeaders64->OptionalHeader.MinorLinkerVersion,
			temp_ntHeaders64->OptionalHeader.SizeOfCode,
			temp_ntHeaders64->OptionalHeader.SizeOfInitializedData,
			temp_ntHeaders64->OptionalHeader.SizeOfUninitializedData,
			temp_ntHeaders64->OptionalHeader.AddressOfEntryPoint,
			temp_ntHeaders64->OptionalHeader.BaseOfCode,
			temp_ntHeaders64->OptionalHeader.ImageBase,
			temp_ntHeaders64->OptionalHeader.SectionAlignment,
			temp_ntHeaders64->OptionalHeader.FileAlignment,
			temp_ntHeaders64->OptionalHeader.MajorOperatingSystemVersion,
			temp_ntHeaders64->OptionalHeader.MinorOperatingSystemVersion,
			temp_ntHeaders64->OptionalHeader.MajorImageVersion,
			temp_ntHeaders64->OptionalHeader.MinorImageVersion,
			temp_ntHeaders64->OptionalHeader.MajorSubsystemVersion,
			temp_ntHeaders64->OptionalHeader.MinorSubsystemVersion,
			temp_ntHeaders64->OptionalHeader.Win32VersionValue,
			temp_ntHeaders64->OptionalHeader.SizeOfImage,
			temp_ntHeaders64->OptionalHeader.SizeOfHeaders,
			temp_ntHeaders64->OptionalHeader.CheckSum,
			temp_ntHeaders64->OptionalHeader.Subsystem,
			temp_ntHeaders64->OptionalHeader.DllCharacteristics,
			temp_ntHeaders64->OptionalHeader.SizeOfStackReserve,
			temp_ntHeaders64->OptionalHeader.SizeOfStackCommit,
			temp_ntHeaders64->OptionalHeader.SizeOfHeapReserve,
			temp_ntHeaders64->OptionalHeader.SizeOfHeapCommit,
			temp_ntHeaders64->OptionalHeader.LoaderFlags,
			temp_ntHeaders64->OptionalHeader.NumberOfRvaAndSizes
		);
	}
	else {  // x86 architecture
		wprintf_s(
			L"Magic: \033[35m0x%x\033[0m\n"
			L"Linker Ver. (Major): \033[35m0x%x\033[0m\n"
			L"Linker Ver. (Minor): \033[35m0x%x\033[0m\n"
			L"Size of Code: \033[35m0x%x\033[0m\n"
			L"Size of Initialized Data: \033[35m0x%x\033[0m\n"
			L"Size of Uninitialized Data: \033[35m0x%x\033[0m\n"
			L"Entry Point: \033[35m0x%x\033[0m\n"
			L"Base of Code: \033[35m0x%x\033[0m\n"
			L"Base of Data: \033[35m0x%x\033[0m\n"
			L"Image Base: \033[35m0x%lx\033[0m\n"
			L"Section Alignment: \033[35m0x%x\033[0m\n"
			L"File Alignment: \033[35m0x%x\033[0m\n"
			L"OS Ver. (Major): \033[35m0x%x\033[0m\n"
			L"OS Ver. (Minor): \033[35m0x%x\033[0m\n"
			L"OS Image Ver. (Major): \033[35m0x%x\033[0m\n"
			L"OS Image Ver. (Minor): \033[35m0x%x\033[0m\n"
			L"Subsystem Ver. (Major): \033[35m0x%x\033[0m\n"
			L"Subsystem Ver. (Minor): \033[35m0x%x\033[0m\n"
			L"Win32 Version Value: \033[35m0x%x\033[0m\n"
			L"Size of Image: \033[35m0x%x\033[0m\n"
			L"Size of Headers: \033[35m0x%x\033[0m\n"
			L"Checksum: \033[35m0x%x\033[0m\n"
			L"Subsystem: \033[35m0x%x\033[0m\n"
			L"DLL Characteristics: \033[35m0x%x\033[0m\n"
			L"Size of Stack Reserve: \033[35m0x%lx\033[0m\n"
			L"Size of Stack Commit: \033[35m0x%lx\033[0m\n"
			L"Size of Heap Reserve: \033[35m0x%lx\033[0m\n"
			L"Size of Heap Commit: \033[35m0x%lx\033[0m\n"
			L"Loader Flags: \033[35m0x%x\033[0m\n"
			L"Number of RVAs and : \033[35m0x%x\033[0m\n",
			temp_ntHeaders32->OptionalHeader.Magic,
			temp_ntHeaders32->OptionalHeader.MajorLinkerVersion,
			temp_ntHeaders32->OptionalHeader.MinorLinkerVersion,
			temp_ntHeaders32->OptionalHeader.SizeOfCode,
			temp_ntHeaders32->OptionalHeader.SizeOfInitializedData,
			temp_ntHeaders32->OptionalHeader.SizeOfUninitializedData,
			temp_ntHeaders32->OptionalHeader.AddressOfEntryPoint,
			temp_ntHeaders32->OptionalHeader.BaseOfCode,
			temp_ntHeaders32->OptionalHeader.BaseOfData,
			temp_ntHeaders32->OptionalHeader.ImageBase,
			temp_ntHeaders32->OptionalHeader.SectionAlignment,
			temp_ntHeaders32->OptionalHeader.FileAlignment,
			temp_ntHeaders32->OptionalHeader.MajorOperatingSystemVersion,
			temp_ntHeaders32->OptionalHeader.MinorOperatingSystemVersion,
			temp_ntHeaders32->OptionalHeader.MajorImageVersion,
			temp_ntHeaders32->OptionalHeader.MinorImageVersion,
			temp_ntHeaders32->OptionalHeader.MajorSubsystemVersion,
			temp_ntHeaders32->OptionalHeader.MinorSubsystemVersion,
			temp_ntHeaders32->OptionalHeader.Win32VersionValue,
			temp_ntHeaders32->OptionalHeader.SizeOfImage,
			temp_ntHeaders32->OptionalHeader.SizeOfHeaders,
			temp_ntHeaders32->OptionalHeader.CheckSum,
			temp_ntHeaders32->OptionalHeader.Subsystem,
			temp_ntHeaders32->OptionalHeader.DllCharacteristics,
			temp_ntHeaders32->OptionalHeader.SizeOfStackReserve,
			temp_ntHeaders32->OptionalHeader.SizeOfStackCommit,
			temp_ntHeaders32->OptionalHeader.SizeOfHeapReserve,
			temp_ntHeaders32->OptionalHeader.SizeOfHeapCommit,
			temp_ntHeaders32->OptionalHeader.LoaderFlags,
			temp_ntHeaders32->OptionalHeader.NumberOfRvaAndSizes
		);
	}

	// Define Data Directory names
	LPCWSTR DataDirectoryNames[] = {
		L"Export Directory", 
		L"Import Directory", 
		L"Resource Directory", 
		L"Exception Directory",
		L"Security Directory",
		L"Base Relocation Table",
		L"Debug Directory",
		L"Architecture Specifical Data",
		L"RVA of GlobalPtr",
		L"TLS Directory",
		L"Load Configuration Directory",
		L"Bound Import Directory",
		L"Import Address Table",
		L"Delay Load Import Descriptors",
		L".NET header",
		L"RESERVED"
	};


	wprintf_s(L"\n\033[32m%s\033[0m\033\t\t\t[32m%s\033[0m\033\t\t\t[32m%s\033[0m\n"
		"--------------\t\t\t-------\t\t\t----\n", 
		L"Data Directory", 
		L"Address", 
		L"Size");

	// Display data directory with addresses and sizes
	if (magic_bytes == 0x20B) {  // x86-64 architecture
		for (DWORD i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; i++) {
			wprintf_s(L"%-25s\t\033[35m0x%08X\033[0m\t\t\033[35m0x%08X\033[0m\n",
				DataDirectoryNames[i],
				temp_ntHeaders64->OptionalHeader.DataDirectory[i].VirtualAddress,
				temp_ntHeaders64->OptionalHeader.DataDirectory[i].Size
			);

		}
	}
	else {  // x86 architecture
		for (DWORD i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; i++) {
			wprintf_s(L"%-25s\t\033[35m0x%08X\033[0m\t\t\033[35m0x%08X\033[0m\n",
				DataDirectoryNames[i],
				temp_ntHeaders32->OptionalHeader.DataDirectory[i].VirtualAddress,
				temp_ntHeaders32->OptionalHeader.DataDirectory[i].Size
			);

		}
	}

}


VOID PrintSectionHeaders(PIMAGE_SECTION_HEADER sectHeaders, WORD numberOfSects)
{
	wprintf_s(L"\n\n\033[31mSection Headers\033[0m\n"
		"---------------\n\n"
	);

	wprintf_s(L"\n\033[32m%s\033[0m\t\t\t\033[32m%s\033[0m\t\033[32m%s\033[0m\t\033[32m%s\033[0m"		
		"\t\033[32m%s\033[0m\n"
		"----\t\t\t---------\t--------\t-------------\t---------------\n",
		L"Name",
		L"Raw Addr.",
		L"Raw Size",
		L"Virtual Addr.",
		L"Characteristics"
	);

	for (DWORD i = 0; i < numberOfSects; i++)
		wprintf_s(L"\033[33m%-8.8hs\033[0m\t\t\033[35m%x\033[0m\t\t\033[35m%x\033[0m"
			"\t\t\033[34m%x\033[0m\t\t\033[35m%lx\033[0m\n",
			sectHeaders[i].Name,
			sectHeaders[i].PointerToRawData,
			sectHeaders[i].SizeOfRawData,
			sectHeaders[i].VirtualAddress,
			sectHeaders[i].Characteristics
		);

}

DWORD GetImportDirectoryOffset(PVOID ntHeaders, WORD magic_bytes)
{
	LPCWSTR DataDirectoryNames[] = {
		L"Export Directory",
		L"Import Directory",
		L"Resource Directory",
		L"Exception Directory",
		L"Security Directory",
		L"Base Relocation Table",
		L"Debug Directory",
		L"Architecture Specifical Data",
		L"RVA of GlobalPtr",
		L"TLS Directory",
		L"Load Configuration Directory",
		L"Bound Import Directory",
		L"Import Address Table",
		L"Delay Load Import Descriptors",
		L".NET header",
		L"RESERVED"
	};

	if (magic_bytes == 0x20B) { // x86-64 architecture
		PIMAGE_NT_HEADERS64 temp_ntHeaders64 = reinterpret_cast<PIMAGE_NT_HEADERS64>(ntHeaders);

		// Display data directory with addresses and sizes
		for (DWORD i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; i++)
			if (DataDirectoryNames[i] == L"Import Directory")
				return temp_ntHeaders64->OptionalHeader.DataDirectory[i].VirtualAddress;
	}
	else { // x86 architecture
		PIMAGE_NT_HEADERS32 temp_ntHeaders32 = reinterpret_cast<PIMAGE_NT_HEADERS32>(ntHeaders);

		// Display data directory with addresses and sizes
		for (WORD i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; i++)
			if (DataDirectoryNames[i] == L"Import Directory")
				return temp_ntHeaders32->OptionalHeader.DataDirectory[i].VirtualAddress;
	}


	return NULL;

}

DWORD RvaToOffset(PIMAGE_SECTION_HEADER sectHeaders, WORD numSections, DWORD sizeOfHeaders, DWORD rva) {
	// Handle RVAs located in the PE Header
	if (rva < sizeOfHeaders)
		return rva;

	for (WORD i = 0; i < numSections; i++) {
		DWORD startRva = sectHeaders[i].VirtualAddress;
		DWORD rawSize = sectHeaders[i].SizeOfRawData;
		DWORD rawPtr = sectHeaders[i].PointerToRawData;

		// skip sections with no data
		if (rawSize == 0 || rawPtr == 0)
			continue;

		// validity check. Is it within expected memory space?
		if (rva >= startRva && rva < (startRva + rawSize)) {
			return (rva - startRva) + rawPtr;
		}
	}


	return 0;

}


VOID PrintImportDescriptors(PIMAGE_IMPORT_DESCRIPTOR importDescriptor, LPVOID lpBaseAddress, PIMAGE_SECTION_HEADER sectHeaders, WORD numSections, DWORD sizeOfHeaders)
{
	wprintf_s(L"\n\n\033[31mImports\033[0m\n"
		"-------\n\n"
	);

	wprintf_s(L"\n\033[32m%s\033[0m\t\t\t\t\t\t\t\033[32m%s\033[0m\t\033[32m%s\033[0m\t\t\033[32m%s\033[0m\n"
		"----\t\t\t\t\t\t\t------------------\t-------\t\t----------\n",
		L"Name",
		L"OriginalFirstThunk",
		L"NameRVA",
		L"FirstThunk"
	);

	while (importDescriptor->Name) {
		DWORD nameOffset = RvaToOffset(sectHeaders, numSections, sizeOfHeaders, importDescriptor->Name);
		if (nameOffset == 0)
			break;

		auto dllName = reinterpret_cast<LPSTR>(reinterpret_cast<PBYTE>(lpBaseAddress) + nameOffset);

		wprintf_s(L"\033[33m%-56hs\033[0m\033[34m%-20x\033[0m\t\033[34m%x\033[0m\t\t\033[34m%x\033[0m\n",
			dllName,
			importDescriptor->OriginalFirstThunk,
			importDescriptor->Name,
			importDescriptor->FirstThunk
		);

		importDescriptor++;
			
	}
}

