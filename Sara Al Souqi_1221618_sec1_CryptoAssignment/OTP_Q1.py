def read_ciphertexts(filename):
    """
    Read ciphertexts from a file.
    Each line in the file is one ciphertext in hex format (e.g., '4f2a7b9c').
    We convert each pair of hex digits into a decimal byte (0-255).
    """

    ciphertexts = []

    # open the file in text mode, UTF-8 encoding
    with open(filename, "r", encoding="utf-8") as f:
        # enumerate gives us line number (starting from 1) + actual line
        for lineNum, line in enumerate(f, start=1):
            line = line.strip()  # remove spaces/newlines from start and end

            if not line:
                # skip empty lines
                continue
            
            # if length of hex string is odd, remove the last character to make it even
            # because every 2 hex chars represent 1 byte
            if len(line) % 2 != 0:
                print(f"Warning: Line {lineNum} has an odd number of hex characters. The last character will be removed.")
                line = line[:-1]

            bytesList = []

            # convert ciphertext from hex string to decimal byte values
            # (in Python, XOR is done between integers, not hex strings)
            for i in range(0, len(line), 2):
                byte_hex = line[i:i+2]      # take 2 hex characters
                try:
                    byte_decimal = int(byte_hex, 16)  # convert hex → decimal
                except ValueError:
                    # if the hex is invalid, stop and show where the problem is
                    raise ValueError(f"Invalid hex '{byte_hex}' on line {lineNum}")
                bytesList.append(byte_decimal)

            # one list per ciphertext line
            ciphertexts.append(bytesList)
        
    return ciphertexts


def xor_two_lists(ciphertextsA, ciphertextsB):
    """
    XOR two ciphertext byte lists position by position.
    If they have different lengths, we only XOR up to the shorter length.
    """

    L = min(len(ciphertextsA), len(ciphertextsB))
    xor_result = []

    for i in range(L):
        # XOR the two bytes at the same position
        xor_value = ciphertextsA[i] ^ ciphertextsB[i]
        xor_result.append(xor_value)

    return xor_result 


def XORMatrix(ciphertexts):
    """
    Build an XOR 'matrix' (actually a dict) for all pairs of ciphertexts.
    Key: (i, j) = indices of ciphertexts 
    Value: list of XOR results for that pair.
    """

    xor_matrix = {}
    n = len(ciphertexts)

    # loop over all pairs (i, j) with i < j
    for i in range(n):
        for j in range(i+1, n):
            xorList = xor_two_lists(ciphertexts[i], ciphertexts[j])
            xor_matrix[(i, j)] = xorList

    return xor_matrix


def generate_XOR_plaintext_candidates(x):
    """
    Given one XOR byte x = C1[i] XOR C2[i] = P1[i] XOR P2[i],
    generate ALL possible plaintext character pairs (ch1, ch2)
    such that ord(ch1) XOR ord(ch2) == x.

    We restrict plaintext chars to:
        space + uppercase letters + lowercase letters
    to keep things realistic for English text.
    """

    AllowedChar = " ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    candidates = []

    for ch1 in AllowedChar:
        for ch2 in AllowedChar:
            # ord() converts character → ASCII decimal value
            if (ord(ch1) ^ ord(ch2)) == x:
                candidates.append((ch1, ch2))

    return candidates


def char_score(ch):
    """
    Give a 'score' to each character based on how likely it is in English.
    This is used for ranking plaintext candidate pairs later.

    - space ' ' is the most common → highest score
    - common letters (e, t, a, o, i, n, s, r, h, ...) → high score
    - other lowercase letters → medium score
    - uppercase letters → lower score (less common in the middle of text)
    """

    if ch == ' ':
        return 50  # space is very common (≈ 18% occurrence)

    # Very High frequency letters (≈7%–13%)
    very_high = "etaoin"

    # High frequency letters (≈4%–7%)
    high = "shrdl"

    # Medium frequency (≈2%–4%)
    medium = "cumwfgypb"

    # Low frequency (≈1%–2%)
    low = "vkxjqz"

    # Assign scores depending on frequency range

    if ch.lower() in very_high:
        return 35 if ch.islower() else 20

    if ch.lower() in high:
        return 30 if ch.islower() else 15

    if ch.lower() in medium:
        return 25 if ch.islower() else 12

    if ch.lower() in low:
        return 15 if ch.islower() else 8
    
    # any other character (not expected, but just in case)
    return 0


def plaintext_candidate_sort(candidates):
    """
    Take a list of plaintext candidate pairs (ch1, ch2),
    compute a score for each pair using char_score,
    and return the same list sorted from most likely → least likely.
    """

    score_list = []

    for (ch1, ch2) in candidates:
        # total score = score of first char + score of second char
        score = char_score(ch1) + char_score(ch2)
        # store ((ch1,ch2), score) so we can sort by score
        score_list.append(((ch1, ch2), score))

    # sort descending by score (highest score first)
    score_list.sort(key=lambda item: item[1], reverse=True)

    # keep only the pair (ch1, ch2), remove the score
    plaintext_pairs = [item[0] for item in score_list[:]]
    
    return plaintext_pairs


if __name__ == "__main__":
    # 1) Read ciphertexts from file
    ciphertexts = read_ciphertexts("ciphers.txt")
    print("Ciphertexts (as byte values):")
    for idx, ct in enumerate(ciphertexts, start=1):
        print(f"C{idx}:", ct)
    
    # 2) Compute XOR for every pair of ciphertexts
    xor_matrix = XORMatrix(ciphertexts)
    print("\nXOR Matrix Results (decimal):")
    for (i, j), values in xor_matrix.items():
        print(f"C{i+1} XOR C{j+1}:", values)

    # 3) For each pair and each position, generate and sort plaintext candidates
    print("\nCandidate plaintext lists for each pair:")
    for (i, j), xor_values in xor_matrix.items():
        print(f"\n   Candidates for pair C{i+1} XOR C{j+1}   ")

        for pos, x in enumerate(xor_values):
            # all possible plaintext pairs for this XOR value
            all_plaintext_candidate = generate_XOR_plaintext_candidates(x)
            # same candidates, but sorted by how likely (frequency-based)
            sort_candidates = plaintext_candidate_sort(all_plaintext_candidate)

            print(f"\nPosition {pos}, XOR = {x} (0x{x:02x})")
            print(f"  Total candidate pairs: {len(sort_candidates)}")

            # print the first 10 most likely plaintext pairs as a sample
            show = sort_candidates[:10]
            print(f"  Sample (top {len(show)} by frequency): {show}")
