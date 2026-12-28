
# PE_FileParser

```
Name: PE_FileParser
Version: 1.0.0-enterprise-edition

Synopis: This is a Windows x86-64 (64-bit) based command-line utility named `PE_FileParser`... and let me tell you, this
utility lives up to its name. 100% truth right here ---> "I have never actually seen a PE file parser - parse both an x86 + 
x86-64" binary file - quite like `PE_FileParser`. Given an absolute file path, the PE_FileParser.exe will determine if the PE is x86-64
or x64 based architecture and parse accordingly.
```

<br />
<br />

## PE_FileParser

<br />

The `PE_FileParser.exe` utility will take a PE binary file, parse that file, and then print the headers, 
sections, data directories, and corresponding data. This project was made with a specific end goal of understaning the
Portable Executable (PE) file format in more depth. I specifically wanted to focus on learning and working with the offsets, 
obtaining the import table data, and learning how to access data from a PE x86 or x86-64 binary file. 

<br />

### <ins>Usage</ins>

The `PE_FileParser.exe` is run with the following command:

Example: 


```
FilePath: "C:\windows\system32\ntdll.dll"
```


Run:

```
.\PE_FileParser.exe "C:\windows\system32\ntdll.dll"
```

<br />

Once the target file is selected, `PE_FileParser.exe` will output all identified headers. Every header listed below
isn't alway garunteed to display within the target file results. If the header has no data, it will not print. The headers
listed below are all headers that will be tested for existence and print output data if there is related info:


- DOS Header
- File Headers
- Optional Header
- Section Headers
- Import Table


<br />

Once `PE_FileParser.exe` is run, the output will contain each PE file format section, it's fields, and the corresponding field data. 
The resulting data was tested and confirmed accurate using the following file extensions for both x86 and x86-64 based architectures:

- .exe
- .dll
- .sys
- .scr
- .ocx
- .efi
- .mui
- .num

<br />
<br />

### <ins>Breakdown by Headers</ins>:

<br />

Example: `.\PE_FileParser.exe "c:\windows\system32\ntdll.dll"`

<br />
<br />

- DOS Header:

![img.png](images/img.png)

- File Header:

![img_1.png](images/img_1.png)

<br />

- Optional Header + Data Directories:

![img_2.png](images/img_2.png)

![img_3.png](images/img_3.png)

<br />

- Section Headers

![img_4.png](images/img_4.png)

<br />





