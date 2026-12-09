/**
 * Marcas que los atacantes suelen suplantar, con sus dominios legítimos.
 * Las tres últimas son empresas ficticias usadas en los correos de ejemplo.
 * Para añadir una marca basta con añadir una entrada.
 */
export interface Brand {
  name: string;
  /** Dominios registrables legítimos de la marca. */
  domains: string[];
  /** Palabras que, en el nombre visible, indican que se habla en nombre de la marca. */
  keywords: string[];
}

export const BRANDS: Brand[] = [
  { name: 'PayPal', domains: ['paypal.com', 'paypal.es'], keywords: ['paypal'] },
  {
    name: 'Microsoft',
    domains: ['microsoft.com', 'microsoftonline.com', 'outlook.com', 'live.com', 'office.com', 'office365.com'],
    keywords: ['microsoft', 'outlook', 'office 365', 'office365', 'onedrive', 'sharepoint'],
  },
  { name: 'Apple', domains: ['apple.com', 'icloud.com'], keywords: ['apple', 'icloud', 'itunes'] },
  { name: 'Amazon', domains: ['amazon.com', 'amazon.es', 'amazon.co.uk'], keywords: ['amazon', 'prime video'] },
  { name: 'Google', domains: ['google.com', 'gmail.com', 'google.es'], keywords: ['google', 'gmail'] },
  { name: 'Netflix', domains: ['netflix.com'], keywords: ['netflix'] },
  { name: 'DHL', domains: ['dhl.com', 'dhl.es', 'dhl.de'], keywords: ['dhl'] },
  { name: 'Correos', domains: ['correos.es', 'correos.com'], keywords: ['correos'] },
  {
    name: 'Agencia Tributaria',
    domains: ['agenciatributaria.es', 'agenciatributaria.gob.es'],
    keywords: ['agencia tributaria', 'hacienda'],
  },
  { name: 'BBVA', domains: ['bbva.es', 'bbva.com'], keywords: ['bbva'] },
  { name: 'Santander', domains: ['bancosantander.es', 'santander.com'], keywords: ['santander'] },
  { name: 'CaixaBank', domains: ['caixabank.es', 'caixabank.com'], keywords: ['caixabank', 'la caixa'] },
  { name: 'Facebook', domains: ['facebook.com', 'facebookmail.com', 'meta.com'], keywords: ['facebook', 'meta'] },
  { name: 'Instagram', domains: ['instagram.com'], keywords: ['instagram'] },
  { name: 'LinkedIn', domains: ['linkedin.com'], keywords: ['linkedin'] },
  { name: 'DocuSign', domains: ['docusign.com', 'docusign.net'], keywords: ['docusign'] },
  { name: 'WhatsApp', domains: ['whatsapp.com'], keywords: ['whatsapp'] },
  // Empresas ficticias de los correos de ejemplo
  { name: 'Banco Aurora', domains: ['bancoaurora.example'], keywords: ['banco aurora', 'bancoaurora'] },
  { name: 'Nimbo Envíos', domains: ['nimboenvios.example'], keywords: ['nimbo envios', 'nimboenvios', 'nimbo'] },
  { name: 'Nubia Cloud', domains: ['nubiacloud.example'], keywords: ['nubia cloud', 'nubiacloud'] },
];
