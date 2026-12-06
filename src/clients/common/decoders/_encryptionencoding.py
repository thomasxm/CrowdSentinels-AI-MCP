"""encryptionencoding: decoding operations from chepy 7.6.0, kept as chepy has them.

Adapted from chepy (https://github.com/securisec/chepy, GPL-3.0) by the CrowdSentinel project, also
GPL-3.0. Changes: only the decoding operations are kept (see NOTICE.md in this folder); chepy's
recipe decorator, file/shell/network/clipboard/plugin operations and from_pickle are removed.
"""

import base64
import binascii
import itertools
import json
import re
from typing import Literal, TypeVar

from ._constants import Ciphers, EncryptionConsts
from ._core import ChepyCore
from ._helpers import affine_decipher, detect_delimiter, hex_chars

EncryptionEncodingT = TypeVar("EncryptionEncodingT", bound="EncryptionEncoding")


class EncryptionEncoding(ChepyCore):
    """This class handles most operations related to various encryption
    related operations. This class inherits the ChepyCore class, and all the
    methods are also available from the Chepy class

    Examples:
        >>> from chepy import Chepy
        or
        >>> from chepy.modules.encryptionencoding import EncryptionEncoding
    """

    def __init__(self, *data):
        super().__init__(*data)

    def rot_13(self, amount=13, rotate_lower=True, rotate_upper=True, rotate_numbers=False) -> EncryptionEncodingT:
        """Rot 13

        Args:
            amount (int, optional): Rotate amount. Defaults to 13.
            rotate_lower (bool, optional): Rotate lowercase. Defaults to True.
            rotate_upper (bool, optional): Rotate uppercase. Defaults to True.
            rotate_numbers (bool, optional): Rotate numbers. Defaults to False.

        Returns:
            Chepy: The Chepy object.
        """
        text = self._convert_to_str()
        result = []
        for char in text:
            if rotate_lower and "a" <= char <= "z":  # Lowercase letters
                result.append(chr((ord(char) - ord("a") + amount) % 26 + ord("a")))
            elif rotate_upper and "A" <= char <= "Z":  # Uppercase letters
                result.append(chr((ord(char) - ord("A") + amount) % 26 + ord("A")))
            elif rotate_numbers and "0" <= char <= "9":  # Numbers
                result.append(chr((ord(char) - ord("0") + amount) % 10 + ord("0")))
            else:
                result.append(char)  # Non-alphabetical characters remain unchanged
        self.state = "".join(result)
        return self

    def rot_47(self, rotation: int = 47) -> EncryptionEncodingT:
        """ROT 47 encoding

        A slightly more complex variation of a caesar cipher, which includes
        ASCII characters from 33 '!' to 126 '~'. Default rotation: 47.

        Args:
            rotation (int, optional): Amount to rotate by. Defaults to 14.

        Returns:
            Chepy: The Chepy object.

        Examples:
            >>> Chepy("some").rot_47().out
            b"D@>6"
        """
        decoded_string = ""
        for char in self._convert_to_str():
            if ord(char) >= 33 and ord(char) <= 126:
                decoded_char = chr((ord(char) - 33 + rotation) % 94 + 33)
                decoded_string += decoded_char
            else:
                decoded_string += char  # pragma: no cover
        self.state = decoded_string.encode()
        return self

    def rot_47_bruteforce(self) -> EncryptionEncodingT:
        """ROT 47 bruteforce

        Returns:
            Chepy: The Chepy object.
        """
        hold = {}
        data = self._convert_to_str()
        for r in range(1, 94):
            decoded_string = ""
            for char in data:
                if ord(char) >= 33 and ord(char) <= 126:
                    decoded_char = chr((ord(char) - 33 + r) % 94 + 33)
                    decoded_string += decoded_char
                else:
                    decoded_string += char  # pragma: no cover
            hold[str(r)] = decoded_string.encode()
        self.state = hold
        return self

    def rot_8000(self):
        """Rot8000

        Returns:
            Chepy: The Chepy object.
        """
        data = self._convert_to_str()
        valid_code_points = {
            33: True,
            127: False,
            161: True,
            5760: False,
            5761: True,
            8192: False,
            8203: True,
            8232: False,
            8234: True,
            8239: False,
            8240: True,
            8287: False,
            8288: True,
            12288: False,
            12289: True,
            55296: False,
            57344: True,
        }

        BMP_SIZE = 0x10000

        rotlist = {}  # the mapping of char to rotated char
        hiddenblocks = []
        startblock = 0

        for key, value in valid_code_points.items():
            if value:
                hiddenblocks.append({"start": startblock, "end": key - 1})
            else:
                startblock = key

        validintlist = []  # list of all valid chars
        currvalid = False

        for i in range(BMP_SIZE):
            if i in valid_code_points:
                currvalid = valid_code_points[i]
            if currvalid:
                validintlist.append(i)

        rotatenum = len(validintlist) // 2

        # go through every valid char and find its match
        for i in range(len(validintlist)):
            rotlist[chr(validintlist[i])] = chr(validintlist[(i + rotatenum) % (rotatenum * 2)])

        outstring = ""

        for char in data:
            # if it is not in the mappings list, just add it directly (no rotation)
            if char not in rotlist:
                outstring += char  # pragma: no cover
                continue  # pragma: no cover

            # otherwise, rotate it and add it to the string
            outstring += rotlist[char]

        self.state = outstring.encode()
        return self

    def xor(
        self,
        key: str,
        key_type: Literal["hex", "utf8", "base64", "decimal", "raw"] = "hex",
    ) -> EncryptionEncodingT:
        """XOR state with a key. In raw format, both the state and the key is converted
        to a bytearray.

        Args:
            key (str): Required. The key to xor by
            key_type (str, optional): The key type. Valid values are hex, utf8, decimal and base64. Defaults to "hex".

        Returns:
            Chepy: The Chepy object.

        Examples:
            >>> Chepy("secret").xor(key="secret", key_type="utf8").to_hex()
            000000000000
        """

        x = bytearray(b"")

        if key_type == "raw":
            _data_ba = bytearray()
            _data = self._convert_to_str()
            _data_ba.extend(map(ord, _data))
            raw_key = bytearray()
            raw_key.extend(map(ord, key))
            for char, key_val in zip(_data_ba, itertools.cycle(raw_key)):
                x.append(char ^ key_val)

        # check if state is a list and keys are list
        elif isinstance(self.state, bytearray) and isinstance(key, bytearray):
            for char, key_val in zip(self.state, itertools.cycle(key)):
                x.append(char ^ key_val)

        else:
            if key_type == "utf8":
                key = str(key)
                key = binascii.hexlify(key.encode())
            elif key_type == "base64":
                key = binascii.hexlify(base64.b64decode(key.encode()))
            elif key_type == "decimal":
                if int(key) < 0 or int(key) > 255:
                    raise ValueError("Invalid decimal key")  # pragma: no cover

            _s = self._convert_to_bytes()

            if key_type == "decimal":
                for b in _s:
                    x.append(b ^ int(key))
            else:
                key = binascii.unhexlify(key)
                for char, key_val in zip(_s, itertools.cycle(key)):
                    x.append(char ^ key_val)

        self.state = bytes(x)
        return self

    def xor_bruteforce(self, length: int = 100, crib: bytes | str | None = None) -> EncryptionEncodingT:
        """Brute force single byte xor

        For multibyte xor bruteforce, use chepy.extras.crypto_extras.xor_bruteforce_multi
        function

        Args:
            length (int, optional): How to bytes to bruteforce. Defaults to 100.
            crib (Union[bytes, str, None], optional): Check for crib in xored value. Defaults to None.

        Returns:
            Chepy: The Chepy object.

        Examples:
            >>> c = Chepy("pf`qfw").xor_bruteforce()
            {'00': bytearray(b'pf`qfw'),
            '01': bytearray(b'qgapgv'),
            '02': bytearray(b'rdbsdu'),
            '03': bytearray(b'secret'), # here is our secret xored with the hex key 03
            '04': bytearray(b'tbdubs'),
            '05': bytearray(b'ucetcr'),
            ...}
            >>> c.get_by_key("03").bytearray_to_str()
            secret
            >>> c.xor("03").bytearray_to_str()
            pf`qfw
        """
        crib = self._str_to_bytes(crib)
        original = self.state
        found = {}
        keys = hex_chars()
        self.state = original[:length]
        for key in keys:
            self.xor(key)
            if crib is not None:
                if crib in self.state:
                    found[key] = self.state
            else:
                found[key] = self.state
            self.state = original[:length]
        self.state = found
        return self

    def jwt_decode(self) -> EncryptionEncodingT:
        """Decode a JWT token. Does not verify

        Returns:
            Chepy: The Chepy object.
        """

        def _b64decode_pad(s):
            s += "=" * (-len(s) % 4)
            return json.loads(base64.urlsafe_b64decode(s))

        token = self._convert_to_str()
        parts = token.split(".")
        self.state = {
            "header": _b64decode_pad(parts[0]),
            "payload": _b64decode_pad(parts[1]),
        }
        return self

    def vigenere_decode(self, key: str) -> EncryptionEncodingT:
        """Vigenere decode

        Args:
            key (str): Key

        Raises:
            ValueError: Key is not alpha
            ValueError: Key is not provided

        Returns:
            Chepy: The Chepy object.
        """
        input_str = self._convert_to_str()
        alphabet = "abcdefghijklmnopqrstuvwxyz"
        output = ""
        fail = 0
        key = key.lower()

        if not key:
            raise ValueError("No key entered")  # pragma: no cover
        if not key.isalpha():
            raise ValueError("The key must consist only of letters")  # pragma: no cover

        for i in range(len(input_str)):
            if input_str[i].isalpha() and input_str[i].lower() in alphabet:
                is_upper = input_str[i].isupper()
                input_char = input_str[i].lower()
                key_char = key[(i - fail) % len(key)]
                key_index = alphabet.index(key_char)
                input_index = alphabet.index(input_char)
                encoded_index = (input_index - key_index + len(alphabet)) % len(alphabet)
                encoded_char = alphabet[encoded_index]
                output += encoded_char.upper() if is_upper else encoded_char
            else:
                output += input_str[i]
                fail += 1

        self.state = output
        return self

    def affine_decode(self, a: int = 1, b: int = 1) -> EncryptionEncodingT:
        """Decode Affine cipher

        Args:
            a (int, optional): Multiplier value. Defaults to 1
            b (int, optional): Additive value. Defaults to 1

        Returns:
            Chepy: The Chepy object.

        Examples:
            >>> Chepy("TFDSFU").affine_decode().o
            "SECRET"
        """
        self.state = affine_decipher(self._convert_to_str(), a, b)
        return self

    def from_morse_code(
        self,
        dot: str = ".",
        dash: str = "-",
        letter_delim: str = " ",
        word_delim: str = "\n",
    ) -> EncryptionEncodingT:
        """Decode morse code

        Args:
            dot (str, optional): The char for dot. Defaults to ".".
            dash (str, optional): The char for dash. Defaults to "-".
            letter_delim (str, optional): Letter delimiter. Defaults to " ".
            word_delim (str, optional): Word delimiter. Defaults to "\\n".

        Returns:
            Chepy: The Chepy object.
        """
        decode = ""
        morse_code_dict = dict(EncryptionConsts.MORSE_CODE_DICT)  # a copy: chepy changed the shared table in place
        for k, v in morse_code_dict.items():
            morse_code_dict[k] = v.replace(".", dot).replace("-", dash)

        morse_code_dict = {value: key for key, value in morse_code_dict.items()}
        for chars in self._convert_to_str().split(letter_delim):
            if word_delim in chars:
                chars = re.sub(
                    word_delim, "", chars, count=2
                )  # chepy passes re.I positionally: count=2, kept as chepy has it
                if morse_code_dict.get(chars) is not None:
                    decode += " " + morse_code_dict.get(chars, "")
                else:  # pragma: no cover
                    decode += " " + chars
            else:
                decode += morse_code_dict.get(chars, "")
        self.state = decode
        return self

    def from_letter_number_code(self, delimiter: str | bytes = " ", join_by: str | bytes = "") -> EncryptionEncodingT:
        """Decode A1Z26

        Args:
            delimiter (Union[str, bytes], optional): Split on. Defaults to ' '.
            join_by (Union[str, bytes], optional): Join output by. Defaults to ''.

        Returns:
            Chepy: The Chepy object.
        """
        data = self._convert_to_str()
        delimiter = detect_delimiter(data, default_delimiter=delimiter)
        data = data.split(delimiter)
        hold = ["§" for _ in range(len(data))]
        for d in data:
            try:
                hold[int(d[1:])] = d[0]
            except Exception:  # pragma: no cover
                continue
        self.state = join_by.join(hold).encode()
        return self

    def bifid_decode(self, key: str | bytes = ""):
        """Bifid / polybius decode

        Args:
            key (Union[str, bytes], optional): Key. Defaults to "".

        Returns:
            Chepy: The Chepy object.
        """
        key = self._bytes_to_str(key)
        key = "".join(re.findall(r"[A-Z]+", key))
        keyword_str = key.upper().replace("J", "I")
        # keyword_set = set(keyword_str)
        alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # pragma: allowlist secret
        structure = []

        output = ""
        count = 0
        trans = ""

        polybius = Ciphers.gen_polybius_square(keyword_str)

        for letter in self._convert_to_str().replace("J", "I"):
            alp_ind = letter.upper() in alpha
            pol_ind = -1

            if alp_ind:
                for i in range(5):
                    if letter.upper() in polybius[i]:
                        pol_ind = polybius[i].index(letter.upper())
                        trans += f"{i}{pol_ind}"

                if letter in alpha:
                    structure.append(True)  # pragma: no cover
                elif alp_ind:
                    structure.append(False)
            else:
                structure.append(letter)  # pragma: no cover

        for pos in structure:
            if isinstance(pos, bool):
                coords = [int(trans[count]), int(trans[count + len(trans) // 2])]

                output += polybius[coords[0]][coords[1]] if pos else polybius[coords[0]][coords[1]].lower()
                count += 1
            else:
                output += pos  # pragma: no cover

        self.state = output
        return self

    def huffman_decode(self, huffman_codes: dict[str, str]) -> EncryptionEncodingT:
        """Huffman decode

        Args:
            huffman_codes (Dict[str, str]): Huffman codes as a dict

        Returns:
            Chepy: The Chepy object.
        """
        decoded_data = ""
        current_code = ""

        encoded_data = self._convert_to_str()
        for bit in encoded_data:
            current_code += bit
            for char, code in huffman_codes.items():
                if code == current_code:
                    decoded_data += char
                    current_code = ""
                    break

        self.state = decoded_data
        return self

    def cetacean_decode(self) -> EncryptionEncodingT:
        """Cetacean decode

        Returns:
            Chepy: The Chepy object.
        """
        binaryArray = []

        for char in self._convert_to_str():
            if char == " ":
                binaryArray.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0])
            else:
                binaryArray.append(1 if char == "e" else 0)

        byteArray = []

        for i in range(0, len(binaryArray), 16):
            byteArray.append("".join(map(str, binaryArray[i : i + 16])))

        self.state = "".join([chr(int(byte, 2)) for byte in byteArray])
        return self

    def railfence_decode(self, key=2, offset=0) -> EncryptionEncodingT:
        """Decode railfence

        Args:
            key (int, optional): Key. Should be equal or larger than data. Defaults to 2.
            offset (int, optional): Offset. Defaults to 0.

        Returns:
            Chepy: The Chepy object.
        """
        key, offset = int(key), int(offset)
        cipher = self._convert_to_str()

        if key < 2:
            raise ValueError("Key has to be bigger than 2")  # pragma: no cover
        if key > len(cipher):
            raise ValueError("Key should be smaller than the cipher's length")  # pragma: no cover

        if offset < 0:
            raise ValueError("Offset has to be a positive integer")  # pragma: no cover

        cycle = (key - 1) * 2
        plaintext = [""] * len(cipher)

        j = 0
        for y in range(key):
            for x in range(len(cipher)):
                if (y + x + offset) % cycle == 0 or (y - x - offset) % cycle == 0:
                    plaintext[x] = cipher[j]
                    j += 1

        self.state = "".join(plaintext).strip()
        return self

    def from_zeckendorf(self, space_delim=".", byte_delim="|") -> EncryptionEncodingT:
        """Decode a Zeckendorf representation into bytes.

        Args:
            space_delim (str, optional): Delimiter for space-separated Fibonacci numbers. Defaults to ".".
            byte_delim (str, optional): Delimiter for byte-separated groups. Defaults to "|".

        Returns:
            Chepy: The Chepy object.
        """
        if isinstance(space_delim, str):
            space_delim = space_delim.encode()
        if isinstance(byte_delim, str):
            byte_delim = byte_delim.encode()

        data = self._convert_to_bytes()
        parts = data.split(byte_delim)
        decoded_bytes = []

        for part in parts:
            if not part:  # Empty part represents 0
                decoded_bytes.append(0)  # pragma: no cover
            else:
                # Sum the Fibonacci numbers
                fib_nums = [int(s) for s in part.split(space_delim) if s]
                byte_val = sum(fib_nums)
                decoded_bytes.append(byte_val)

        self.state = bytes(decoded_bytes)
        return self

    def sms_decode_multitap(self):
        """
        Decode multi-tap SMS format to text.
        Example: '7778866' -> 'SUN'
        Preserves special characters that aren't numeric keypresses.

        Returns:
            Chepy: The Chepy object.
        """
        KEY_MAP = {
            "2": "ABC",
            "3": "DEF",
            "4": "GHI",
            "5": "JKL",
            "6": "MNO",
            "7": "PQRS",
            "8": "TUV",
            "9": "WXYZ",
            "0": " ",
        }

        result = []
        i = 0

        encoded = self._convert_to_str()

        while i < len(encoded):
            current_char = encoded[i]

            # If it's not a digit, preserve it as-is
            if not current_char.isdigit():
                result.append(current_char)
                i += 1
                continue

            # If it's not a valid key, preserve it
            if current_char not in KEY_MAP:  # pragma: no cover
                result.append(current_char)
                i += 1
                continue

            letters = KEY_MAP[current_char]
            letters_count = len(letters)

            # Count consecutive same digits
            count = 0
            while i < len(encoded) and encoded[i] == current_char:
                count += 1
                i += 1

            # Decode groups of presses, handling wrapping
            while count > 0:
                presses_for_this_letter = count % letters_count
                if presses_for_this_letter == 0:
                    presses_for_this_letter = letters_count

                letter_index = presses_for_this_letter - 1
                result.append(letters[letter_index])
                count -= presses_for_this_letter

        self.state = "".join(result)
        return self
