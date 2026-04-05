import {
  CredentialsProviderConfig,
  CredentialsProviderInstance,
} from "../shared/types.js";

export function CredentialsProvider(
  config: CredentialsProviderConfig
): CredentialsProviderInstance {
  return {
    id: "credentials",
    type: "credentials",
    name: config.name ?? "Credentials",
    authorize: config.authorize,
  };
}
