def LetterToNum(letter):
    # Convert capital letter 'A'..'Z' to number 0..25
    return ord(letter) - ord('A')

def NumToLetter(Num):
    # Convert number 0..25 back to capital letter 'A'..'Z'
    return chr(Num + ord('A'))

def find_keyStream(plaintext, ciphertext):
    """
    Compute the keystream K[i] = (C[i] - P[i]) mod 26
    using the known plaintext and ciphertext.
    """
    keyStream = []
    for P_ch, C_ch in zip(plaintext, ciphertext):
        P = LetterToNum(P_ch)
        C = LetterToNum(C_ch)
        k = (C - P) % 26
        keyStream.append(k)
    return keyStream
    
def RecoverKeyCandidates(keyStream, max_len):
    """
    Try all key lengths L from 1 to max_len.
    A length L is valid if positions with same i % L
    have the same keystream value (same key letter).
    """
    n = len(keyStream)
    candidate_key = []

    for L in range(1, max_len+1):
        flag = True     # assume L is valid
        for i in range(n):
            for j in range(i + 1, n):
                """
                If positions i and j fall in the same key column (because the Vigenère key repeats every L characters)
                Then both positions must use the SAME key letter.
                So their keystream values must be identical.
                If they differ, this L cannot be the true key length.
                """
                if i%L == j%L and keyStream[i] != keyStream[j]:         
                    flag = False        # contradiction (L not valid)
                    break
                
            # Stop checking this L if we already know it is invalid
            if not flag:
                break
        # If we found no contradictions, then L is a valid key length.
        if flag:
            key_nums = keyStream[:L]
            key = "".join(NumToLetter(k) for k in key_nums) 
            candidate_key.append((L,key))
    return candidate_key

if __name__ == "__main__":
    plaintext = "HAPPPY"
    ciphertext = "MOGZDD"
    max_len = 6

    # Compute keystream from known plaintext/ciphertext
    keystream = find_keyStream(plaintext, ciphertext)
    print("Recovered keystream (numeric):", keystream)
    print("Recovered keystream (letters):", "".join(NumToLetter(k) for k in keystream))

    # Search for all valid key lengths up to 6
    candidates = RecoverKeyCandidates(keystream, max_len)

    # Display results
    print("\nPossible keys (length, key):")
    for L, key in candidates:
        print(f"L = {L}:  key = {key}")

        # --- Check uniqueness ---
    if len(candidates) == 0:
        print("\nNo valid key length ≤ 6 found.")
    elif len(candidates) == 1:
        L, key = candidates[0]
        print(f"\nThe encryption key is uniquely recovered: length = {L}, key = {key}")
    else:
        print("\nThe encryption key is NOT unique.")
        print("There are multiple valid keys that produce the same keystream.")


