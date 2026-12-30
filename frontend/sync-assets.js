// The Angular build copies all assets from src/resources. Localize the French
// static metadata as well so crawlers see it before Angular starts.
const fs = require('fs');
const path = require('path');

const buildDir = process.argv[2];
if (buildDir) {
  const frenchIndex = path.join(buildDir, 'fr/index.html');
  if (fs.existsSync(frenchIndex)) {
    const index = fs.readFileSync(frenchIndex, 'utf8');
    fs.writeFileSync(frenchIndex, index
      .replaceAll('BXL Explorer', 'Explorateur BXL')
      .replaceAll('Explore BDLXS blocks, transactions, and addresses.', 'Explorez les blocs, les transactions et les adresses de BDLXS.')
      .replace('/resources/favicons/site.webmanifest', '/resources/favicons/site.fr.webmanifest'));
  }
}
