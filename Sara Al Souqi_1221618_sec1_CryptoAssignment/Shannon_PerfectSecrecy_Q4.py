
m_size = int(input("Enter message space size (m_size): "))   
k_size = int(input("Enter key space size (k_size): "))

print("\nEnter Enc(k, m) as an expression using k, m, m_size, k_size.")
print("Example: (m + k) % m_size")
Enc_expr = input("Enc(k, m) = ")

print("\nEnter Dec(k, c) as an expression using k, c, m_size, k_size.")
print("Example: (c - k) % m_size")
Dec_expr = input("Dec(k, c) = ")


def Enc(k, m):
    try:
        return eval(Enc_expr, {}, {
            "k": k,
            "m": m,
            "m_size": m_size,
            "k_size": k_size
        })
    except Exception as e:
        print(f"\n[ERROR in Enc] while computing Enc(k = {k}, m = {m}): {e}")
        return None

def Dec(k, c):
    try:
        return eval(Dec_expr, {}, {
            "k": k,
            "c": c,
            "m_size": m_size,
            "k_size": k_size
        })
    except Exception as e:
        print(f"\n[ERROR in Dec] while computing Enc(k = {k}, c = {c}): {e}")
        return None

def check_correctness():
    # ------------ Check Enc/Dec correctness --------------
    print()
    for m in range(m_size):
        for k in range (k_size):

            c = Enc(k, m)
            if c is None:
                print("Stopping: error in Enc. Please fix the encryption rule.")
                return False
            
            if not 0 <= c < m_size:
                print(f"\nOut of range! Ciphertext range is 0 .. {m_size - 1}")
                print(f"Range Error Enc(k = {k}, m = {m}) = {c}\n") 
                print("Perfect Secrecy NO\n")
                return False
            
            m_afterDec = Dec(k, c)
            if m_afterDec is None:
                print("Stopping: error in Dec. Please fix the decryption rule.")
                return False
            
            print(f"m = {m}, k = {k}  →  Enc({k},{m}) = {c}   |   c = {c}, k = {k}  →  Dec({k},{c}) = {m_afterDec}")

            if m_afterDec != m:
                print(f"ERROR! Dec(k, Enc(k,m)) != m for m = {m}, k = {k}, got m after Dec(c,k) = {m_afterDec}")
                print("Enc/Dec are NOT consistent. Stop.\n")
                return False
    print("\nEnc and Dec are consistent for all m, k.\n")
    return True

def Shannon_Perfect_Secrecy():

    # -------- Create Ciphertext Distribution Table --------
    # Creates a table with m_size rows and m_size columns 
    cipher_count = [[0]*m_size for _ in range(m_size)]  
    for m in range(m_size):
        for k in range(k_size):
            c = Enc(k, m)
            cipher_count[m][c] += 1 

    # print the count table
    print("Count table (how many keys produce each ciphertext):\n")
    for m in range(m_size):
        print(f"m = {m} : {cipher_count[m]}")
    
    # -------- Test perfect secrecy --------
    perfect = True
    for c in range (m_size):
       first_count = cipher_count[0][c]
       for m in range(1, m_size):
           if cipher_count[m][c] != first_count:
               perfect = False
               break
        
       if not perfect:
            break   
    
    if perfect:
        print("Perfect Secrecy YES\n")
    else:
        print("Perfect Secrecy NO\n") 

def print_table_format():
    print("\n------ Encryption Table ------\n")

    M_col = len(str(m_size - 1)) + 2   # width for M column
    K_col = len(str(k_size - 1)) + 2   # width for K column
    C_col = len(str(m_size - 1)) + 2   # width for C column

    for m in range(m_size):
        mid = k_size // 2
        print(f"{'M':<{M_col}}{'K':<{K_col}}{'C':<{C_col}}")
        print()
        for k in range(k_size):
            c = Enc(k, m)
            if k == mid:
                # Print message label ONLY for the first key
                print(f"{m:<{M_col}}{k:<{K_col}}{c:<{C_col}}")
            else:
                print(f"{'':<{M_col}}{k:<{K_col}}{c:<{C_col}}")

        print("-" * (M_col + K_col + C_col))


if __name__ == "__main__":
    if check_correctness():
        print_table_format()
        Shannon_Perfect_Secrecy()

