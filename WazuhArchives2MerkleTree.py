import subprocess as sp
import argparse
import os, json, hashlib

from colorama import Fore,Style,init
init(autoreset=True)
GREEN= Fore.GREEN+Style.BRIGHT
CYAN = Fore.CYAN+Style.BRIGHT
BLUE = Fore.BLUE+Style.BRIGHT
MAGENTA= Fore.MAGENTA+Style.BRIGHT
YELLOW = Fore.YELLOW+Style.BRIGHT
WHITE = Fore.WHITE+Style.BRIGHT
RESET = Style.RESET_ALL

def showBanner():
	print(f"{CYAN}╭───────────────────────────────────────────────────────────╮{RESET}")
	print(f"{CYAN}│{RESET}   {BLUE}🛡️ ⚔ Wazuh.Archives{RESET} {GREEN}->{RESET} {MAGENTA}Ⓜ ⓔ ⓡ ⓚ ⓛ ⓔ Ⓣ ⓡ ⓔ ⓔ {RESET} {YELLOW}  🔐 {RESET}  {CYAN}      │{RESET}")
	print(f"{CYAN}│{RESET} {YELLOW}🛠️  {RESET}{GREEN}Ensuring the Integrity{RESET}                 {YELLOW}   🔒  🔒 {RESET} {CYAN}     │{RESET}")
	print(f"{CYAN}│{RESET}            {GREEN} of Wazuh's Archives         {RESET} {YELLOW}  📄      📄{RESET}{CYAN}     │{RESET}")
	print(f"{CYAN}│{RESET}                                                     {CYAN}      │{RESET}")
	print(f"{CYAN}│{RESET}{WHITE} >_ python3 {os.path.basename(__file__)} <path> -g/rootMT -c{RESET}{CYAN}│{RESET}")
	print(f"{CYAN}│{RESET} {WHITE}  >_ Author: Nelson Cacuango [aka. ncx0r]{RESET}         {CYAN}        │{RESET}")
	print(f"{CYAN}╰───────────────────────────────────────────────────────────╯{RESET}")
	print("\n")

def findWazuhArchives_getSHA256(directory, output_file='wazuh_archives_hashes.txt'):
    try:
        # Verifica si el directorio existe
        if not os.path.isdir(directory):
            print(f"❌ Error: El directorio '{directory}' no existe.")
            return None

        # Buscar archivos .log de forma recursiva
        find_cmd = ['find', directory, '-type', 'f', '-name', '*.log', '-print0']
        WazuhArchivesFiles = sp.run(find_cmd, stdout=sp.PIPE, stderr=sp.PIPE, check=True)

        # Calcular SHA256 usando xargs y sha256sum
        sha256_cmd = ['xargs', '-0', 'sha256sum']
        output = sp.run(sha256_cmd, input=WazuhArchivesFiles.stdout, stdout=sp.PIPE, stderr=sp.PIPE, check=True)

        # Obtener líneas completas con hash + ruta
        lines = output.stdout.decode().splitlines()
        formatted_lines = [f'"{line}"' for line in lines]

        # Crear lista tipo Python
        formatted_list = "[\n  " + ",\n  ".join(formatted_lines) + "\n]"

        # Guardar en archivo
        with open(output_file, 'w') as f:
            f.write(formatted_list + "\n")

        print(f"  ✅ Hashes saved on '{output_file}'")
        return formatted_list

    except sp.CalledProcessError as e:
        print("❌ Error ejecutando comando:")
        print(e.stderr.decode())
        return None

# Building Merkle Tree
def sha256(data: str) -> str:
    return hashlib.sha256(data.encode('utf-8')).hexdigest()

def build_merkle_tree(leaves: list) -> dict:
    """
    Construye un árbol de Merkle usando solo los hashes como hojas.
    Devuelve el árbol como un diccionario.
    """

    # Inicializa los nodos hoja con los hashes originales
    nodes = [{'hash': leaf} for leaf in leaves]
    tree_levels = [nodes]

    while len(tree_levels[-1]) > 1:
        current_level = tree_levels[-1]
        next_level = []

        for i in range(0, len(current_level), 2):
            left = current_level[i]
            if i + 1 < len(current_level):
                right = current_level[i + 1]
            else:
                right = left  # Nodo impar se duplica

            combined = left['hash'] + right['hash']
            parent_hash = sha256(combined)

            next_level.append({
                'hash': parent_hash,
                'left': left,
                'right': right
            })

        tree_levels.append(next_level)

    return tree_levels[-1][0]  # Nodo raíz

def load_hashes_file(filepath: str) -> list:
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"No se encontró el archivo: {filepath}")
    
    with open(filepath, 'r') as f:
        content = f.read()

    # Elimina corchetes y comillas, y divide en líneas
    lines = content.strip().strip('[]').splitlines()

    # Extraer solo el hash (antes del primer espacio)
    hashes = [line.strip().strip('",').split()[0] for line in lines if line.strip()]
    return hashes

def save_merkle_tree_as_json(tree: dict, output_file='merkle_tree.json'):
    with open(output_file, 'w') as f:
        json.dump(tree, f, indent=2)
    print(f"  ✅ Merkle Tree saved on '{output_file}'")

if __name__ == "__main__":
    showBanner()
    parser = argparse.ArgumentParser(description='Obtener SHA256 de archivos .log en un directorio.')
    parser.add_argument(
        'directory',
        nargs='?',  # Hace que sea opcional
        default='/var/ossec/logs/archives/',
        help='Directorio raíz para buscar archivos .log (por defecto: /var/ossec/logs/archives/)'
    )

    args = parser.parse_args()
    findWazuhArchives_getSHA256(args.directory)

    input_file = 'wazuh_archives_hashes.txt'
    output_file = 'merkle_tree.json'

    try:
        leaves = load_hashes_file(input_file)
        if len(leaves) == 0:
            raise ValueError("El archivo no contiene hashes válidos.")

        merkle_tree = build_merkle_tree(leaves)

        # Imprimir el Merkle Root
        print(f"  🔐 Merkle Tree Root: {merkle_tree['hash']}")

        # Guardar árbol completo
        save_merkle_tree_as_json(merkle_tree, output_file)

    except Exception as e:
        print(f"❌ Error: {e}")
