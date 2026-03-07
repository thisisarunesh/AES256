#include <iostream>
#include <windows.h>
#include <wincrypt.h>
#include <unordered_map>

using namespace std;

int main (int argc, char* argv[])
{
	unordered_map <string, int> map = {{"encrypt", 1}, {"decrypt", 2}};

	if (argc < 4)
	{
		cout << "Usage: " << argv[0] << " <input_file> <option> <key>" << endl;
		cout << "Options: encrypt or decrypt" << endl;
		return 1;
	}

	else
	{
		switch (map[argv[2]])
		{
			case 1:
			{
				HCRYPTPROV provider;
				HCRYPTHASH hash;
				HCRYPTKEY key;

				CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
				CryptCreateHash(provider, CALG_SHA_256, NULL, NULL, &hash);
				CryptHashData(hash, (BYTE*)argv[3], (DWORD)strlen(argv[3]), NULL);
				CryptDeriveKey(provider, CALG_AES_256, hash, NULL, &key);
				CryptDestroyHash(hash);
			
				HANDLE input_file = CreateFileA(argv[1], GENERIC_READ, NULL, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

				if (input_file == INVALID_HANDLE_VALUE)
				{
					cout << "[-] Failed to open file";
					return 1;
				}

				DWORD file_size = GetFileSize(input_file, NULL);
				vector <BYTE> space(file_size + 16);
				DWORD bytes_to_read;

				if (!ReadFile(input_file, space.data(), file_size, &bytes_to_read, NULL))
				{
					cout << "[-] Failed to read file" << endl;
					CloseHandle(input_file);
					return 1;
				}

				CloseHandle(input_file);

				DWORD length = bytes_to_read;

				if (!CryptEncrypt(key, NULL, TRUE, NULL, space.data(), &length, (DWORD)space.size()))
				{
					cout << "[-] Failed to encrypt" << endl;
					CryptDestroyKey(key);
					CryptReleaseContext(provider, NULL);
					return 1;
				}

				HANDLE output_file = CreateFileA(argv[1], GENERIC_WRITE, NULL, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

				DWORD bytes_to_write;

				WriteFile(output_file, space.data(), length, &bytes_to_write, NULL);
				CloseHandle(output_file);
				CryptDestroyKey(key);
				CryptReleaseContext(provider, NULL);
				cout << "[+] File encrypted successfully" << endl;
				break;
			}
			
			case 2:
			{
				HCRYPTPROV provider;
				HCRYPTHASH hash;
				HCRYPTKEY key;

				CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
				CryptCreateHash(provider, CALG_SHA_256, NULL, NULL, &hash);
				CryptHashData(hash, (BYTE*)argv[3], (DWORD)strlen(argv[3]), NULL);
				CryptDeriveKey(provider, CALG_AES_256, hash, NULL, &key);
				CryptDestroyHash(hash);

				HANDLE input_file = CreateFileA(argv[1], GENERIC_READ, NULL, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

				if (input_file == INVALID_HANDLE_VALUE)
				{
					cout << "[-] Failed to open file" << endl;
					return 1;
				}

				DWORD file_size = GetFileSize(input_file, NULL);
				vector <BYTE> space(file_size + 16);
				DWORD bytes_to_read;

				if (!ReadFile(input_file, space.data(), file_size, &bytes_to_read, NULL))
				{
					cout << "[-] Failed to read file" << endl;
					CloseHandle(input_file);
					return 1;
				}

				CloseHandle(input_file);

				DWORD length = bytes_to_read;

				if (!CryptDecrypt(key, NULL, TRUE, NULL, space.data(), &length))
				{
					cout << "[-] Failed to decrypt" << endl;
					CryptDestroyKey(key);
					CryptReleaseContext(provider, NULL);
					return 1;
				}

				HANDLE output_file = CreateFileA(argv[1], GENERIC_WRITE, NULL, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

				DWORD bytes_to_write;

				WriteFile(output_file, space.data(), length, &bytes_to_write, NULL);
				CloseHandle(output_file);
				CryptDestroyKey(key);
				CryptReleaseContext(provider, NULL);
				cout << "[+] File decrypted successfully" << endl;
				break;
			}
		
			default:
				cout << "[-] Invalid option" << endl;
		}
	}

	return 0;
}