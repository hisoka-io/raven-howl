import { access } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const ENV_NAME = "HOWL_WALLETS_ROOT";

export const loadHowlWallets = async () => {
  const packageRoot = process.env[ENV_NAME]?.trim();
  if (!packageRoot) {
    throw new Error(`${ENV_NAME} must point to packages/wallets of a Howl checkout`);
  }

  const hashPath = resolve(packageRoot, "src/crypto/Poseidon.ts");
  const fieldsPath = resolve(packageRoot, "src/crypto/fields.ts");
  try {
    await Promise.all([access(hashPath), access(fieldsPath)]);
  } catch (error) {
    throw new Error(`${ENV_NAME} does not contain Howl's wallet sources`, { cause: error });
  }

  let hash;
  let fields;
  try {
    [hash, fields] = await Promise.all([
      import(pathToFileURL(hashPath).href),
      import(pathToFileURL(fieldsPath).href),
    ]);
  } catch (error) {
    throw new Error(`${ENV_NAME} sources did not load; run this script with that checkout's tsx`, {
      cause: error,
    });
  }
  if (
    typeof hash.poseidon2Hash !== "function" ||
    typeof hash.poseidon2Permutation !== "function" ||
    typeof fields.Fr !== "function"
  ) {
    throw new Error(`${ENV_NAME} exposes an incompatible hash API`);
  }

  return {
    Fr: fields.Fr,
    poseidon2Hash: hash.poseidon2Hash,
    poseidon2Permutation: hash.poseidon2Permutation,
  };
};
