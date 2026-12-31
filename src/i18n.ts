export type Language = "tr" | "en";

const tr = {
  appSubtitle: "Siber güvenlik",
  navHome: "Ana sayfa",
  navScan: "Tarama",
  navRoadmap: "Yol haritası",
  navProtection: "Koruma",
  navFirewall: "Güvenlik Duvarı",
  navVpn: "VPN",
  navQuarantine: "Karantina",
  navActivity: "Etkinlik Merkezi",
  roadmapNavigationGroup: "Ürün planı",
  securityCenter: "Güvenlik Merkezi",
  localScanService: "Yerel Agent",
  knownHashDatabase: "Bilinen hash veritabanı",
  componentChecking: "Kontrol ediliyor",
  componentRunning: "Çalışıyor",
  componentActive: "Etkin",
  componentDemoActive: "Zararsız demo etkin",
  componentUnavailable: "Kullanılamıyor",
  componentNeedsAttention: "Dikkat gerekiyor",
  componentOutOfSync: "Yeniden yükleme gerekli",
  localProcessingNote: "İnceleme bu cihazda yapılır",
  developmentPreview: "Geliştirme önizlemesi",
  noActiveProtection: "Etkin koruma yok",
  buildMetadata: "Sürüm ve build bilgisi",
  buildLabel: "Build",
  channelDevelopment: "Geliştirme",
  channelPreview: "Önizleme",
  channelStable: "Kararlı",
  profileDebug: "Debug",
  profileRelease: "Release",
  openScan: "Tarama ekranını aç",
  viewActiveScan: "Çalışan taramayı görüntüle",
  selectDatabasePackage: "İmzalı hash paketi seç",
  selectNewDatabasePackage: "Yeni hash paketi seç",
  statusEngineChecking: "Motor denetleniyor",
  statusEngineCheckingTitle: "Tarama motoru denetleniyor",
  statusEngineCheckingDescription:
    "Motorun program dosyaları ve imzaları doğrulanıyor. Bir şey yapmanız gerekmez; bitince tarama kendiliğinden açılır.",
  statusEngineNotConfigured: "Motor ayarlanmamış",
  statusEngineNotConfiguredTitle: "Tarama motoru ayarlanmamış",
  statusEngineUnavailable: "Motor kullanılamıyor",
  statusEngineUnavailableTitle: "Tarama motoru kullanılamıyor",
  statusEngineUnavailableDescription:
    "ClamAV'ın dosyaları, imzaları veya geçici klasörü doğrulanamadı. Ayarladığınız klasörleri kontrol edin, sonra motoru yeniden denetleyin.",
  statusEngineReady: "Taramaya hazır",
  statusEngineReadyTitle: "Dosya ve klasör tarayabilirsiniz",
  statusEngineReadyDescription:
    "ClamAV motoru denetlendi ve hazır. Yalnız siz tarama başlattığınızda çalışır; bilgisayarı sürekli izlemez.",
  statusChecking: "Kontrol ediliyor",
  statusCheckingTitle: "Tarama hazırlanıyor",
  statusCheckingDescription: "Yerel tarama hizmeti ve tarama motorları kontrol ediliyor.",
  statusCheckingHint: "Tarama bileşenlerinin yanıtı bekleniyor",
  statusSetupRequired: "Hash veritabanı henüz kurulmadı",
  statusDatabaseRequiredTitle: "Taramaya başlamak için veritabanı gerekli",
  statusDatabaseRequiredDescription:
    "Nazar, seçilen dosyaları bilinen zararlı dosyaların SHA-256 değerleriyle karşılaştırmak için imzalı bir hash veritabanı gerektirir. Bu, gerçek zamanlı koruma sağlamaz.",
  statusScanReady: "Sınırlı hash taraması açık",
  statusScanReadyTitle: "Dosyaları bilinen hashlerle karşılaştırın",
  statusScanReadyDescription:
    "Bir dosya veya klasör seçin. Nazar, her uygun dosyanın SHA-256 değerini etkin veritabanında arar.",
  statusAttention: "Dikkat gerekiyor",
  statusOfflineTitle: "Tarama hizmeti kullanılamıyor",
  statusOfflineDescription:
    "Şu anda tarama başlatılamıyor. Yeniden deneyin; sorun sürerse Nazar'ı kapatıp açın.",
  statusOfflineHint: "Tarama hizmetini yeniden kontrol edin",
  statusDatabaseErrorTitle: "Tehdit veritabanı kullanılamıyor",
  statusDatabaseErrorDescription:
    "Veritabanı doğrulanamadı, yüklenemedi veya tarama hizmetindeki sürümle eşleşmiyor.",
  statusDatabaseErrorHint: "Tehdit veritabanını yeniden kontrol edin",
  refreshStatus: "Yeniden kontrol et",
  selectFileAndScan: "Dosya tara",
  selectFolderAndScan: "Klasör tara",
  runHarmlessTestScan: "Zararsız test taramasını çalıştır",
  developmentTestPreparing: "Zararsız test hazırlanıyor",
  developmentTestTitle: "Motoru güvenli örnekle sınayın",
  developmentTestDescription:
    "Gömülü imzalı demo paketi etkinleştirir ve zararsız bir metin dosyasını gerçek Agent zincirinde tarar. Örnek malware değildir.",
  developmentTestBoundary:
    "Yalnız test amaçlıdır; gerçek tehdit verisi, etkin koruma veya güvenlik garantisi sağlamaz.",
  developmentManualScanBoundary:
    "Dosya ve klasör taraması kapalı: içerik motoru (ClamAV) bu bilgisayarda ayarlanmamış. Zararsız test taraması yine çalışır.",
  developmentResultBoundary:
    "Bu sonuç beklenen zararsız demo kaydına aittir; gerçek bir malware tespiti veya koruma kanıtı değildir.",
  scanStarting: "Hedef seçiliyor",
  scanQueued: "Kuyruğa alındı",
  scanInProgress: "Tarama devam ediyor",
  scanStepsTitle: "Tarama sırayla şunları yapar",
  scanStepList: "Dosyaları listeler ve özetlerini (SHA-256) hesaplar.",
  scanStepHashCompare: "Özetleri veritabanındaki kayıtlarla karşılaştırır.",
  scanStepLoad:
    "ClamAV imzalarını yükler. Bu çoğunlukla 10–25 saniye sürer; bu sırada sayılar değişmez.",
  scanStepExamine: "ClamAV dosyaları inceler, ardından sonuç gösterilir.",
  scanStepsUnknown:
    "Motor hangi adımda olduğunu bildirmez; sayıların durması takıldığı anlamına gelmez.",
  scanMayLeave: "Başka bir ekrana geçebilirsiniz, tarama sürer. Nazar'ı kapatırsanız tarama durur.",
  scanElapsedSeconds: "Geçen süre: {seconds} sn",
  scanElapsedMinutes: "Geçen süre: {minutes} dk {seconds} sn",
  scanLastReportedFile: "Son bildirilen dosya",
  cancelScan: "Taramayı iptal et",
  scanCancellationRequested: "İptal isteği gönderildi",
  scanWorkspaceTitle: "Dosya ve klasör taraması",
  scanWorkspaceIntro:
    "Nazar seçtiğiniz dosyaları bu bilgisayarda inceler. Sonuç üç şeyi ayrı söyler: neye bakılabildi, ne bulundu, ne yapıldı.",
  contentEngine: "İçerik motoru (ClamAV)",
  engineClamav: "ClamAV motoru",
  engineNazarHash: "Nazar hash motoru",
  engineStateNotConfigured: "Ayarlanmamış",
  engineStateChecking: "Denetleniyor",
  engineStateReady: "Hazır",
  engineStateUnavailable: "Kullanılamıyor",
  engineStateUnknown: "Bilinmiyor; tarama hizmeti yanıt vermiyor",
  engineReadyVersion: "Hazır · sürüm {version}",
  enginesNow: "Şu an kullanılabilen motorlar",
  enginesNowNote: "Motorlar yalnız tarama sırasında çalışır; sürekli koruma sağlamaz.",
  hashEngineEmpty: "Kayıt yok; hiçbir tehdidi tanıyamaz",
  hashEngineDemo: "Yalnız zararsız deneme kaydını tanır",
  hashEngineRecords: "Hazır · {count} kayıt",
  engineCheckingReason:
    "Dosya ve klasör taraması henüz kapalı: ClamAV motoru denetleniyor. Bitince düğmeler kendiliğinden açılır.",
  engineUnavailableReason:
    "Dosya ve klasör taraması kapalı: ClamAV'ın dosyaları, imzaları veya geçici klasörü doğrulanamadı. Klasörleri kontrol edip motoru yeniden denetleyin.",
  engineSetupHint:
    "Geliştirici için: npm run fetch:clamav motoru indirir ve şu üç ayarı yazdırır: NAZAR_CLAMAV_ENGINE_DIR, NAZAR_CLAMAV_DB_DIR, NAZAR_CLAMAV_TEMP_DIR. Ayarlardan sonra Nazar'ı yeniden açın.",
  recheckEngine: "Motoru yeniden denetle",
  engineRecheckFailed: "Motor yeniden denetlenemedi.",
  agentVersion: "Tarama hizmeti sürümü",
  knownHashes: "bilinen hash",
  databaseRequiredForScan:
    "Taramayı başlatmak için önce imzalı hash veritabanını etkinleştirin.",
  lastScan: "Son tarama",
  currentScan: "Şu anki tarama",
  waitingForResult: "Sonuç bekleniyor",
  noScanYet: "Henüz tarama yapılmadı",
  noScanDescription: "Başlamak için bir dosya veya klasör seçin.",
  scanCancelled: "Tarama iptal edildi",
  scanCancelledDescription: "Seçilen hedefin taraması tamamlanmadı.",
  scanPickerCancelledDescription: "Dosya veya klasör seçimi kapatıldı; hiçbir hedef taranmadı.",
  scanTimedOut: "Tarama süre sınırına ulaştı",
  scanTimedOutDescription:
    "Tarama, yapılandırılmış toplam süre sınırına ulaştığı için durduruldu. Sonuç raporu üretilmedi ve hiçbir güvenlik sonucu çıkarılmamalıdır.",
  scanRejected: "Tarama başlatılamadı",
  scanRejectedDescription:
    "Seçilen hedef güvenlik veya kaynak sınırı nedeniyle taranamadı.",
  headlineFindingOne: "Bulgu var: 1 dosya bir tehdit kaydıyla eşleşti",
  headlineFindingMany: "Bulgu var: {count} dosya tehdit kayıtlarıyla eşleşti",
  headlineFindingAtLeast: "Bulgu var: {count} veya daha fazla dosya tehdit kayıtlarıyla eşleşti",
  headlineAlsoUnverified: "bazı içerik doğrulanamadı",
  headlineAlsoIncomplete: "inceleme eksik",
  headlineNoKnownGap: "Bulgu yok; bilinen bir inceleme eksiği de yok",
  headlineUnverified: "Bulgu yok; ancak bazı içerik doğrulanamadı",
  headlineIncomplete: "Bulgu yok; ancak inceleme eksik",
  headlineNoFiles: "Seçilen yerde incelenecek dosya yok",
  verdictFinding:
    "Eşleşen dosyaları açmayın ve nereden geldiklerini kontrol edin. Eşleşme yanlış alarm da olabilir.",
  verdictUnverified:
    "Bazı dosyaların içine tam bakıldığı doğrulanamadı. Bu, zararlı oldukları anlamına gelmez; temiz oldukları da söylenemez.",
  verdictIncomplete: "Bazı içeriğe bakılamadı; o dosyalar için “temiz” denemez. Nedenleri aşağıda.",
  verdictNoFiles: "Klasör boş olabilir. Başka bir dosya veya klasör seçin.",
  coverageHeading: "Kapsam: neye bakılabildi",
  coverageSummary: "Tam incelenen: {examined} / {total} dosya",
  coverageExamined: "Tam incelendi",
  coverageExaminedHint: "Bilinen bir eksik yok",
  coverageStructureVerified: "Arşivin yapısı denetlendi",
  coverageStructureVerifiedHint: "Arşivde motordan gizli kalan bir bölüm görülmedi",
  coverageUnverified: "İçeriği doğrulanamadı",
  coverageUnverifiedHint: "Motor sorun bildirmedi; her yerine bakıp bakmadığı bilinmiyor",
  coveragePartiallyExamined: "Kısmen incelendi",
  coveragePartiallyExaminedHint: "Dosyanın bir bölümüne bakılamadı",
  coverageNotExamined: "İncelenemedi",
  coverageNotExaminedHint: "Dosyadan sonuç alınamadı",
  coverageUnlistedNote:
    "İçeriği doğrulanamayan dosyaların hepsi bu listede adıyla yer almaz (örneğin sıradan PDF dosyaları).",
  coverageEngineProblem: "{engine}: {status}. Bu motorun bakması gereken dosyalar eksik sayılır.",
  coverageEngineNotConfigured:
    "İçerik motoru ayarlanmamış; dosyalar yalnız bilinen hash kayıtlarıyla karşılaştırıldı.",
  noticedBy: "Fark eden: {sources}",
  sourceNazar: "Nazar'ın kendi denetimi",
  sourceClamav: "ClamAV motoru",
  findingsHeading: "Bulgu: ne bulundu",
  findingRule: "Kayıt adı",
  findingEngine: "Bulan",
  actionHeading: "Eylem: ne yapıldı",
  actionReportOnly:
    "Hiçbir şey yapılmadı: hiçbir dosya değiştirilmedi, silinmedi veya karantinaya alınmadı. Nazar yalnız bildirir.",
  examinedByHeading: "Ne inceledi: motorlar ve sürümleri",
  engineStatusRan: "Çalıştı",
  engineStatusNotConfigured: "Ayarlanmamış; çalışmadı",
  engineStatusUnavailable: "Kullanılamadı; çalışmadı",
  engineStatusFailed: "Hata verdi; yarıda kaldı",
  engineStatusTimedOut: "Süresi doldu; yarıda kaldı",
  engineVersion: "sürüm {version}",
  signatureVersion: "imza sürümü {version}",
  hashEngineNoRecords: "Karşılaştıracak kayıt yoktu",
  developmentScanCompletedDetectionOne: "Beklenen zararsız demo eşleşmesi bulundu",
  developmentScanCompletedDetectionMany: "{count} zararsız demo eşleşmesi bulundu",
  developmentScanCompletedNoMatch: "Zararsız demo eşleşmesi bulunamadı",
  developmentDemoNoMatchDescription:
    "Beklenen demo hash eşleşmedi. Bu yalnızca motor testinin başarısız olduğunu gösterir; dosyanın güvenliği hakkında sonuç vermez.",
  noKnownMatchDescription:
    "İncelenen içerik, bilinen bir tehdit kaydıyla eşleşmedi. Bu sonuç dosyaların güvenli olduğunu garanti etmez; yeni, değiştirilmiş veya kayıtlarda bulunmayan tehditler tespit edilmeyebilir.",
  filesSeen: "Listelenen dosya",
  filesScanned: "Özeti hesaplanan dosya",
  bytesScanned: "Okunan veri",
  detections: "Bulgular",
  issues: "Tam incelenemeyen dosyalar",
  path: "Taranan yer",
  reportTruncated:
    "Aşağıdaki dosya listeleri boyut sınırı nedeniyle kısaltıldı; kapsam sayıları eksiksizdir.",
  resultListProgress: "{visible}/{total} kayıt gösteriliyor; {remaining} kayıt kaldı.",
  resultListComplete: "Döndürülen {count} kaydın tümü gösteriliyor.",
  showMoreResults: "{count} kayıt daha göster ({remaining} kaldı)",
  scopeOfVersion: "Bu sürümün kapsamı",
  scopeOfVersionDescription:
    "Dosya ve klasörleri yalnızca siz başlattığınızda tarar ve tam SHA-256 eşleşmelerini bildirir. Gerçek zamanlı izleme, davranışsal analiz, otomatik karantina, güvenlik duvarı ve VPN henüz kullanılamaz.",
  protectionModules: "Koruma modülleri",
  productAreaSecurityName: "Güvenlik",
  productAreaSecurityDescription:
    "Tarama, tehdit veritabanı, algılama derinliği, gerçek zamanlı koruma ve karantina",
  productAreaNetworkName: "Ağ ve gizlilik",
  productAreaNetworkDescription: "Güvenlik duvarı politikaları, bağlantı görünürlüğü ve VPN",
  productAreaIntelligenceDescription:
    "İmza, statik analiz, davranış ve ölçülebilir makine öğrenmesini birleştiren planlı karar katmanı",
  productAreaActivityName: "Etkinlik merkezi",
  productAreaActivityDescription: "Yerel güvenlik olayları, tarama geçmişi ve denetlenebilir karar kayıtları",
  productAreaModuleCount: "{count} yetenek",
  openProductArea: "Alanı aç",
  viewRoadmapDetail: "Yol haritası ayrıntısı",
  intelligenceBoundaryTitle: "AI destekli; AI'ya bağımlı değil",
  intelligenceBoundaryDescription:
    "Nazar Zekâsı M7 için planlanmıştır. İmza, kural ve davranış kanıtlarını açıklanabilir bir risk puanında birleştirecek; tek başına dosya silme kararı vermeyecektir.",
  moduleCount: "{count} modül",
  moduleScannerName: "Tarama Motoru",
  moduleScannerDescription: "İsteğe bağlı tam SHA-256 eşleştirmesi",
  moduleRealtimeName: "Gerçek Zamanlı Koruma",
  moduleRealtimeDescription: "İşletim sistemine özel dosya sensörleri",
  moduleFirewallName: "Güvenlik Duvarı",
  moduleFirewallDescription: "Uygulama ve bağlantı politikaları",
  moduleVpnName: "VPN",
  moduleVpnDescription: "Güvenli bağlantı ve ağ gizliliği",
  openRoadmap: "Tüm yol haritası",
  roadmapEyebrow: "M0 → M7 güvenlik kapıları",
  roadmapTitle: "Nazar ürün yol haritası",
  roadmapIntro:
    "Çalışan temeli, geliştirilen parçaları ve planlanan koruma katmanlarını aynı güvenlik sırasıyla gösterir.",
  roadmapTruthNote:
    "Bir modülün burada görünmesi etkin koruma sağladığı anlamına gelmez. Bugün yalnız sizin başlattığınız tarama çalışır: imzalı hash veritabanıyla tam eşleştirme ve, yalnız geliştirme derlemelerinde, ayrı süreçte çalışan ClamAV motoru.",
  roadmapCompletionGate: "Tamamlanma kapısı",
  roadmapDependencies: "Bağımlılıklar",
  roadmapRelatedModules: "İlgili ürün modülleri",
  roadmapSource: "Plan kaynağı: docs/roadmap.tr.md ve docs/roadmap.en.md",
  roadmapPhaseCompleted: "Kapı geçildi",
  roadmapPhaseInProgress: "Geliştiriliyor",
  roadmapPhaseNext: "Sıradaki aşama",
  roadmapPhasePlanned: "Planlandı",
  roadmapModuleVerified: "Doğrulandı",
  roadmapModuleAvailablePreview: "Kısıtlı önizleme",
  roadmapModuleInProgress: "Geliştiriliyor",
  roadmapModuleNext: "Sıradaki",
  roadmapModulePlanned: "Planlandı",
  roadmapModuleScope: "Kapsam tanımlanacak",
  roadmapM0Title: "Sözleşmeler ve güven sınırları",
  roadmapM0Summary:
    "Mimari, tehdit modeli, üçüncü taraf veri politikası, IPC sınırları ve Windows-first taşınabilir temel.",
  roadmapM0Gate: "Türkçe ve İngilizce güven sınırları aynı anlamla belgelenir.",
  roadmapM1Title: "Rust çekirdeği ve Agent",
  roadmapM1Summary:
    "Ortak tarama çekirdeği, sürümlü protokol, ayrı Agent süreci ve veritabanı doğrulama katmanı.",
  roadmapM1Gate: "Agent sağlık isteğine yanıt verir; bozuk veya bilinmeyen IPC güvenle reddedilir.",
  roadmapM2Title: "İlk gerçek tarama",
  roadmapM2Summary:
    "Sınırlı dosya ve klasör taraması, canlı sayaçlar, iptal, monotonik toplam süre sınırı ve tam SHA-256 bilinen-hash eşleştirmesi.",
  roadmapM2Gate:
    "Sentetik imza bulunur, eşleşmeyen örnek eşleşme üretmez, tarama iptal edilir ve toplam süre sınırı zorlanır.",
  roadmapM3Title: "İmzalı tehdit veritabanı",
  roadmapM3Summary:
    "Ed25519 doğrulamalı .etdb paketi, staging, etkinleştirme ve geri alma önizlemesi; production güven kökü sertleştirmesi sürüyor.",
  roadmapM3Gate: "Değiştirilmiş, eski veya yanlış anahtarlı paket etkinleştirilemez.",
  roadmapM4Title: "Masaüstü entegrasyonu",
  roadmapM4Summary:
    "Native hedef seçimi, gerçek durum, iptal ve veritabanı bilgisi. Geliştirme derlemelerinde ClamAV tabanlı içerik motoru bağlandı (2. aşama); sonuç kapsamı, bulguyu ve eylemi ayrı gösterir.",
  roadmapM4Gate: "Arayüz başarılı ve başarısız bütün Agent durumlarını doğru gösterir.",
  roadmapM5Title: "Algılama derinliği",
  roadmapM5Summary:
    "Nazar'ın kendi algılama motoru ertelendi, iptal edilmedi. Bağımsızlık kolu olarak sürer: önce ClamAV veritabanındaki dosya kimlikleri, sonra program bölümleri, en son desen kuralları ve arşivler.",
  roadmapM5Gate: "Yanlış pozitif, kaçırma ve performans kıyasları sürüm kapısını geçer.",
  roadmapM6Title: "Platform koruması",
  roadmapM6Summary:
    "Windows ile başlayan gerçek zamanlı koruma ve karantina; ortak politika motoru, firewall adaptörleri ve denetlenmiş protokol tabanlı VPN.",
  roadmapM6Gate: "Her platform modülü tehdit modeli, yetki, performans ve geri alma incelemesini geçer.",
  roadmapM7Title: "Nazar Zekâsı",
  roadmapM7Summary:
    "Statik ve davranışsal özellikler, yerel sezgisel puanlama, isteğe bağlı bulut itibarı ve ölçülebilir model kapıları.",
  roadmapM7Gate: "Model, sabit benign ve malicious doğrulama setinde ölçülmeden koruma katmanı sayılmaz.",
  roadmapNoDependency: "Başlangıç aşaması",
  roadmapDependsM0: "M0",
  roadmapDependsM1: "M1",
  roadmapDependsM0M2: "M0–M2",
  roadmapDependsM1M3: "M1–M3",
  roadmapDependsM0M4: "M0–M4",
  roadmapDependsM0M5: "M0–M5 ve ilk kullanılabilir dikey dilim",
  roadmapDependsM5M6: "M5, M6 olay kaynakları ve doğrulanmış veri kümesi",
  roadmapTrustBoundariesName: "Güven sınırları",
  roadmapTrustBoundariesDescription: "Mimari, veri politikası ve sınırlı IPC sözleşmeleri",
  roadmapCoreAgentName: "Çekirdek ve Agent",
  roadmapCoreAgentDescription: "Platformdan bağımsız çekirdek ve ayrı yerel Agent süreci",
  roadmapOnDemandDescription:
    "Yalnız siz başlatırsınız: tam SHA-256 eşleştirmesi; geliştirme derlemelerinde ayrıca ClamAV motoru",
  roadmapThreatDatabaseName: "Tehdit veritabanı",
  roadmapThreatDatabaseDescription: "İmzalı paket doğrulama, staging, etkinleştirme ve geri alma",
  roadmapDesktopName: "Masaüstü entegrasyonu",
  roadmapDesktopDescription: "Native seçim, gerçek durum, iptal ve sonuç çalışma alanı",
  roadmapActivityName: "Etkinlik ve olaylar",
  roadmapActivityDescription: "Yerel olay geçmişi, filtreleme ve saklama kapsamı henüz belgelenecek",
  roadmapDetectionName: "Algılama derinliği",
  roadmapDetectionDescription:
    "Nazar'ın kendi motoru (ertelendi): desen, program dosyası, arşiv ve belge analizi",
  roadmapRealtimeDescription: "Windows, Linux fanotify ve macOS Endpoint Security sensörleri",
  roadmapQuarantineName: "Karantina",
  roadmapQuarantineDescription: "Güvenli nesne izolasyonu ve denetlenebilir karantina kayıtları",
  roadmapFirewallDescription: "Ortak politika motoru ve Windows WFP ile başlayan adaptörler",
  roadmapVpnDescription: "Yeni protokol tasarlamadan denetlenmiş VPN protokolü yönetimi",
  roadmapIntelligenceName: "Nazar Zekâsı",
  roadmapIntelligenceDescription: "Sezgisel ve davranışsal analiz ile isteğe bağlı bulut itibarı",
  stateFoundation: "Geliştiriliyor",
  statePlanned: "Yol haritası",
  liveStatus: "Bileşen durumu",
  scanMethod: "Tarama yöntemi",
  contentAndHashMatching: "ClamAV imzaları ve tam SHA-256",
  signatureSources: "İmza kaynakları",
  exactHashMatching: "Tam SHA-256 eşleştirmesi",
  databaseTrust: "Veritabanı güven profili",
  trustDevelopmentDemo: "Sabitlenmiş geliştirme demosu",
  trustPreview: "Preview imza kökü",
  trustStable: "Stable imza kökü",
  databasePackageDigest: "Etkin paket SHA-256 özeti",
  databaseNotInstalled: "Henüz kurulmadı",
  technicalDetails: "Teknik ayrıntılar",
  databaseActivating: "Etkinleştiriliyor",
  databaseActivationSucceeded: "Veritabanı doğrulandı ve etkin.",
  databaseAgentRestartFailed:
    "Veritabanı etkin; ancak tarama hizmeti yeniden başlatılamadı.",
  databaseActivationRejected: "Paket doğrulanamadı ve etkinleştirilmedi.",
  databaseActivationCancelled: "Veritabanı seçimi kapatıldı; hiçbir paket etkinleştirilmedi.",
  releaseSequence: "Yayın sırası",
  activeSignatures: "Bilinen hash",
  databaseVersion: "Veritabanı sürümü",
  loading: "Nazar hazırlanıyor",
  startupErrorTitle: "Nazar başlatılamadı",
  startupError: "Yerel tarama bileşenleri başlatılamadı.",
  startupErrorHint: "Nazar'ı kapatıp yeniden açın.",
  technicalError: "Teknik hata",
  databaseOperationFailed: "Veritabanı işlemi tamamlanamadı.",
  scanGaveNoResult: "Tarama sonuç vermedi",
  scanOperationFailed: "Tarama tamamlanamadı; seçilen yer hakkında bir şey söylenemez. Yeniden deneyebilirsiniz.",
  issueAdditionalStreams:
    "Görünen içeriğin yanında gizli ek veri var (NTFS veri akışı); bu veri incelenmedi",
  issueDepthLimitReached: "Klasör çok derin; alt klasörlerin bir bölümüne girilmedi",
  issueEntryUnavailable: "Klasördeki bir öğeye erişilemedi",
  issueFileChanged: "Dosya okunurken değişti",
  issueFileTooLarge: "Dosya, boyut sınırından büyük",
  issueFileUnavailable: "Dosya açılamadı; izin yok ya da başka bir program kullanıyor olabilir",
  issueLinkOrReparsePointSkipped: "Başka bir yere giden bağlantı; Nazar bağlantıları izlemez",
  issueMetadataUnavailable: "Dosyanın boyut ve tarih bilgisi okunamadı",
  issueUnsupportedFileType: "Sıradan bir dosya değil (örneğin aygıt)",
  issueDamagedArchive: "Arşiv hasarlı ya da yarım; içi tam okunamadı",
  issueEmbeddedArchive:
    "Dosyanın içinde bir arşiv var (örneğin kurulum programı); tamamının incelendiği bilinmiyor",
  issueEncryptedContent: "Parolalı içerik; parola olmadan içine bakılamaz",
  issueInconsistentArchive:
    "Arşivin kayıtları birbiriyle çelişiyor; farklı programlar içinde farklı şeyler görebilir",
  issueInspectionFailed: "Dosyanın yapısı denetlenemedi",
  issueLimitExceeded: "İçeriğin boyutu ya da sayısı motorun sınırını aşıyor",
  issueUnsupportedCompression: "Motorun açamadığı bir sıkıştırma yöntemi kullanılmış",
  issueUnsupportedContainer: "Bu arşiv türü (RAR) açılamıyor",
  issueZip64Entry: "Büyük arşiv biçimi (ZIP64); motor bu bölümü atlayabilir",
  issueChangedDuringScan: "Dosya tarama sırasında değişti; sonuç artık bu dosyaya ait sayılmaz",
  issueEngineError: "Motor bu dosyada hata verdi",
  issueEngineInterrupted: "Motor bu dosyayı bitirmeden durdu",
  issueEngineNoResult: "Motordan bu dosya için sonuç gelmedi",
  issueEngineSkipped: "Motor bu dosyayı atladı",
  issueUnreadable: "Motor dosyayı okuyamadı",
  issueUnsupportedPath: "Bu ad ya da yol güvenle açılamıyor veya motora iletilemiyor",
  issueUnknown: "Nazar'ın bu sürümünün tanımadığı bir neden",
  errorAgentBusy: "Tarama hizmeti başka bir işlemle meşgul",
  errorUnauthorized: "Tarama isteği doğrulanamadı",
  errorUnsupportedProtocol: "Tarama hizmeti sürümü uyumlu değil",
  errorInvalidRequest: "Tarama isteği geçersiz",
  errorInvalidPath: "Seçilen yol geçersiz",
  errorFrameTooLarge: "Tarama isteği boyut sınırını aşıyor",
  errorScanCancelled: "Tarama iptal edildi",
  errorScanFailed: "Tarama işlemi başarısız oldu",
  errorScanLimitExceeded: "Tarama kaynak sınırını aştı",
  errorScanTimedOut: "Tarama toplam süre sınırını aştı",
  errorUnknown: "Tarama başlatılamadı",
  sigTitle: "ClamAV imzaları",
  sigWhat:
    "İmza, bilinen bir zararlı dosyayı tanıtan kayıttır; ClamAV taradığınız dosyaları bu kayıtlarla karşılaştırır.",
  sigOpen: "İmza güncellemeleri",
  sigDated: "{date} tarihli",
  sigAgeToday: "1 günden yeni",
  sigAgeOne: "1 günlük",
  sigAgeMany: "{count} günlük",
  sigAge: "{age}",
  sigAgeSentence: "İmzalar {age}.",
  sigLineNone: "Yok",
  sigLineUpdating: "Güncelleniyor",
  sigLineAgeUnknown: "Yaşı bilinmiyor",
  sigLineFailed: "son güncelleme denemesi başarısız",
  sigStateLoading: "İmzaların durumu soruluyor.",
  sigStateNone: "Henüz imza yok; dosya ve klasör taraması bu yüzden kapalı.",
  sigStateNotKept: "İmzalar güncel tutulmuyor: indirme izni yok.",
  sigStateNoDate: "İmzaların tarihi bilinmiyor.",
  sigStateNewest: "İmzalar {age}; son denetimde sunucuda daha yenisi yoktu.",
  sigStateOld: "İmzalar eski: {age}. Yeni çıkan tehditler tanınmayabilir.",
  sigStateOldNewest: "İmzalar eski: {age}; ancak son denetimde sunucuda daha yenisi yoktu.",
  sigHomeNeededTitle: "Tarama için ClamAV imzaları gerekiyor",
  sigHomeNoneTitle: "Tarama yapılamıyor: ClamAV imzaları yok",
  sigHomePreparingTitle: "ClamAV imzaları hazırlanıyor",
  sigHomeNotKeptTitle: "ClamAV imzaları güncel tutulmuyor",
  sigHomeClockTitle: "Bilgisayarın saati yanlış görünüyor",
  sigHomeOldTitle: "ClamAV imzaları eski: {age}",
  sigNothingWithoutConsent: "Nazar izniniz olmadan imza indirmez.",
  sigConsentOutdated: "İzin metni değişti; imza indirmek için yeniden izniniz gerekiyor.",
  sigConsentMismatch:
    "Nazar'ın program parçaları birbirine uymuyor; bu yüzden izin istenemiyor ve hiçbir şey indirilmiyor. Nazar'ı yeniden kurun.",
  sigOpensByItself: "Bitince tarama kendiliğinden açılır.",
  sigScanStillPossible: "Tarama yapabilirsiniz.",
  sigMayDownload: "İmzaları şimdi indirebilirsiniz.",
  sigOldRisk: "Yeni çıkan tehditler tanınmayabilir; tarama yine yapabilirsiniz.",
  sigOldButNewest: "Son denetimde sunucuda daha yenisi yoktu; bir şey yapmanız gerekmez.",
  sigUpdateAdvice: "İmzaları şimdi güncelleyin.",
  homeScanIncomplete:
    "Bazı içeriğe bakılamadı; o dosyalar için “temiz” denemez. Nedenleri tarama ekranında.",
  sigAskDownload: "İmzaları indir…",
  sigAskUpdates: "Güncellemeye izin ver…",
  sigUpdateNow: "Şimdi güncelle",
  sigCancel: "İptal",
  sigCancelling: "İptal ediliyor",
  sigAutomatic: "Nazar açıkken günde bir kez kendiliğinden denetle",
  sigAutomaticOff: "Kapalı; imzalar yalnız siz “Şimdi güncelle” deyince denetlenir.",
  sigWithdraw: "İzni geri al…",
  sigFactDate: "İmzaların tarihi",
  sigFactVersions: "Veritabanları",
  sigFactCheck: "Son denetim",
  sigFactAttempt: "Son deneme",
  sigCheckNever: "Henüz yok",
  sigCheckedNothingNewer: "{time} · daha yenisi yoktu",
  sigDatabaseMain: "ana",
  sigDatabaseDaily: "günlük",
  sigDatabaseBytecode: "bytecode",
  sigDatabaseVersion: "{name}: sürüm {version}",
  sigFactGeneration: "Kuşak",
  sigFactCodes: "Kodlar",
  sigFactSuccess: "Son yeni imzalar",
  sigKept: "Eldeki imzalar kullanılmaya devam ediyor.",
  sigMayWork:
    "Çalışmaya ve taramaya devam edebilirsiniz. Nazar'ı kapatırsanız güncelleme durur, eldeki imzalar bozulmaz.",
  sigMayWorkNoScan:
    "Çalışmaya devam edebilirsiniz; tarama, imzalar hazır olunca açılır. Nazar'ı kapatırsanız güncelleme durur.",
  sigNothingToDo: "Bir şey yapmanız gerekmez.",
  sigRetryAuto:
    "Nazar açıkken kendisi yeniden dener; “Şimdi güncelle” ile siz de deneyebilirsiniz.",
  sigRetryManual: "Yeniden denemek için “Şimdi güncelle”yi seçin.",
  sigMustWait: "Sunucu ya da Nazar ara verdi; en erken yeniden deneme: {time}.",
  sigCheckedRecently: "Az önce denetlendi, daha yenisi yoktu; en erken yeni denetim: {time}.",
  sigUpdatesAvailable: "İmzalar güncellenebilir.",
  sigUpdatesChecking: "Motor ve imzalar denetleniyor; bitince güncelleme açılır.",
  sigUpdatesEngineNotConfigured: "ClamAV motoru bu bilgisayarda ayarlanmamış; imza kullanılmıyor.",
  sigUpdatesEngineUnavailable:
    "ClamAV motoru kullanılamadığı için imzalar güncellenemiyor. Önce ana sayfada motoru yeniden denetleyin.",
  sigUpdatesDeveloperFolder:
    "İmzalar geliştiricinin kendi klasöründen geliyor; Nazar bu klasörü güncellemez.",
  sigUpdatesUpdaterMissing:
    "İmzalar güncellenemiyor: ClamAV'ın güncelleme programı eksik ya da değiştirilmiş. ClamAV dosyalarını yeniden kurup Nazar'ı yeniden açın.",
  sigUpdatesStoreUnavailable:
    "İmzaların saklandığı klasör açılamıyor. Diski ve klasör izinlerini kontrol edip Nazar'ı yeniden açın.",
  sigStepIdle: "Şu an süren bir güncelleme yok.",
  sigStepChecking: "Güncelleme hazırlanıyor.",
  sigStepDownloading: "Sunucuya yeni imzalar soruluyor; varsa indiriliyor.",
  sigStepWaitingForScan: "Yeni imzalar indi; denenmeleri için süren taramanın bitmesi bekleniyor.",
  sigStepVerifying: "Yeni imzalar kullanılmadan önce tarama motoruyla deneniyor.",
  sigStepActivating: "Yeni imzalar kullanıma alınıyor.",
  sigStepGoingBack: "Motor eldeki imzaları yükleyemedi; önceki imzalara dönülüyor.",
  sigOutcomeUpdated: "Yeni imzalar indirildi, denendi ve kullanılıyor.",
  sigOutcomeUpdatedNotNewest:
    "Yeni imzalar kullanılıyor; ancak sunucu, verdiğinden daha yenisini duyurmuştu. Bir şey yapmanız gerekmez.",
  sigOutcomeAlreadyCurrent: "Denetlendi; sunucuda daha yenisi yok.",
  sigOutcomeWaiting: "Sunucuya sorulmadı, çünkü bekleme süresi dolmadı.",
  sigOutcomeFailed: "Güncelleme başarısız oldu.",
  sigFailureOffline:
    "Güncelleme başarısız: internete ya da güncelleme sunucusuna ulaşılamadı. İnternet bağlantınızı kontrol edin.",
  sigFailureConnectionFailed:
    "Güncelleme başarısız: sunucuyla bağlantı kurulamadı ya da yarıda koptu. Bu sürerse internet bağlantınızı ve güvenlik duvarınızı kontrol edin.",
  sigFailureServerRefused:
    "Güncelleme başarısız: sunucu isteği şimdilik geri çevirdi. Bir şey yapmanız gerekmez.",
  sigFailureServerError:
    "Güncelleme başarısız: sunucu beklenmeyen bir yanıt verdi. Bir şey yapmanız gerekmez.",
  sigFailurePatchUnavailable:
    "Güncelleme başarısız: sunucu, duyurduğu yeni bölümü henüz vermiyor. Bir şey yapmanız gerekmez.",
  sigFailureDamagedData:
    "Güncelleme başarısız: indirilen veri bozuktu ya da doğrulanamadı, bu yüzden kullanılmadı. Bir şey yapmanız gerekmez.",
  sigFailureLowerVersion:
    "Güncelleme başarısız: sunucu daha eski imzalar verdi; bunlar kullanılmadı. Bir şey yapmanız gerekmez.",
  sigFailureRefusedGeneration:
    "Sunucudaki imzalar motorda çalışmadığı için kullanılmıyor; daha yenisi çıkınca güncellenir. Bir şey yapmanız gerekmez.",
  sigFailureNotEnoughSpace:
    "Güncelleme başarısız: diskte yeterli boş yer yok. En az 1 GB yer açın.",
  sigFailureCancelled: "Güncelleme iptal edildi; hiçbir şey değişmedi.",
  sigFailureTimedOut:
    "Güncelleme başarısız: süre sınırında bitmedi ve durduruldu. İnternet bağlantınız yavaşsa daha sonra deneyin.",
  sigFailureUpdaterNotTrusted:
    "Güncelleme başlatılmadı: ClamAV'ın güncelleme programı eksik ya da değiştirilmiş. ClamAV dosyalarını yeniden kurun.",
  sigFailureScannerFailed:
    "Güncelleme başarısız: yeni imzalar motorla denenemedi, bu yüzden kullanılmadı. Çok bellek kullanan programları kapatıp yeniden deneyin.",
  sigFailureBusy:
    "Güncelleme başlamadı: başka bir Nazar aynı anda güncelliyor. Onun bitmesini bekleyin.",
  sigFailureStoreFailed:
    "Güncelleme başarısız: imzalar bu bilgisayarda okunamadı ya da kaydedilemedi. Diski ve klasör izinlerini kontrol edin.",
  sigFailureUnknown:
    "Güncellemenin sonucu bilinmiyor; yeni imza kullanıma alınmadı. Sürerse teknik ayrıntılardaki kodu bildirin.",
  sigClockBeforeBuildDate:
    "Bilgisayarın saati imzaların tarihinden geride; bu yüzden kaç günlük oldukları söylenemiyor. Tarih ve saat ayarını kontrol edin.",
  sigClockRanBackwards:
    "Bilgisayarın saati geri alınmış görünüyor; bu yüzden imzaların kaç günlük olduğu söylenemiyor. Tarih ve saat ayarını kontrol edin.",
  sigNoticeFellBack:
    "Kullanılan imzalar eksik ya da bozuktu; Nazar elindeki sağlam imzalara geçti. Bir şey yapmanız gerekmez.",
  sigNoticeStateLost:
    "Önceki güncellemelerin kayıtları okunamadı; son denetimin zamanı bilinmiyor. Bir şey yapmanız gerekmez.",
  sigNoticeStateNotSaved:
    "Güncelleme kaydı diske yazılamadı; Nazar yeniden açılınca son denetim eksik görünebilir. Diskteki boş yeri kontrol edin.",
  sigNoticeLeftoversRemain:
    "Eski bir güncellemenin geçici dosyaları silinemedi. Yalnız yer kaplarlar; bir şey yapmanız gerekmez.",
  sigWentBackPrevious:
    "Motor yeni imzaları yükleyemedi. Nazar önceki imzalara döndü ve onları kullanıyor; bir şey yapmanız gerekmez.",
  sigWentBackNoneLeft:
    "Motor eldeki imzaları yükleyemedi ve dönülecek başka imza yok. İmzaların yeniden indirilmesi gerekiyor.",
  sigWentBackKept:
    "Bir taramada imzalar yüklenemedi; sonraki denemede çalıştılar ve kullanılıyorlar. O taramayı yineleyin.",
  sigWentBackFailed:
    "Bir taramada imzalar yüklenemedi; önceki imzalara dönülebildiği de doğrulanamadı, hiçbir şey değişmedi. Taramayı yineleyin.",
  sigAnswerStarted: "Güncelleme başladı.",
  sigAnswerAlreadyRunning: "Bir güncelleme zaten sürüyor.",
  sigAnswerNotAgreed: "Geçerli bir izin olmadığı için hiçbir şey indirilmedi.",
  sigAnswerUpdatesUnavailable: "Güncelleme başlamadı; imzalar şu an güncellenemiyor.",
  sigAnswerAgentBusy:
    "Güncelleme başlamadı: tarama hizmeti imzalarla ilgili başka bir iş yapıyor. Birazdan yeniden deneyin.",
  sigNotAvailable: "Nazar'ın bu sürümünde imza güncellemesi yok.",
  sigErrorSettingsUnavailable:
    "Güncelleme ayarları okunamadı; izin verilip verilmediği bilinmiyor. Nazar'ı kapatıp yeniden açın.",
  sigErrorSettingsNotSaved: "Ayar kaydedilemedi ve değişmedi. Diskteki boş yeri kontrol edin.",
  sigErrorAgentUnavailable: "Tarama hizmeti yanıt vermiyor; imzaların durumu şu an bilinmiyor.",
  sigErrorConsentNotSaved:
    "İzin kaydedilemedi; hiçbir şey indirilmedi. Diskteki boş yeri kontrol edip yeniden deneyin.",
  sigErrorWithdrawalNotSaved:
    "İzin geri alındı, ancak bu diske kaydedilemedi. Nazar yeniden açılınca eski izin geçerli görünebilir; o zaman yeniden geri alın.",
  sigErrorWithdrawalNotConfirmed:
    "İzin geri alındı; ancak süren güncellemenin durduğu doğrulanamadı. Emin olmak için Nazar'ı kapatın.",
  sigErrorAutomaticOffNotSaved:
    "Günlük denetim şimdi kapalı, ancak bu diske kaydedilemedi. Nazar yeniden açılınca yine açık olabilir.",
  sigErrorCancelNotConfirmed:
    "Güncellemenin durduğu doğrulanamadı. Emin olmak için Nazar'ı kapatın.",
  sigErrorCheckNotConfirmed:
    "Tarama hizmeti yanıt vermedi; güncellemenin başladığı doğrulanamadı. Yeniden deneyin.",
  sigErrorUnknown: "İşlem tamamlanamadı; nedeni bilinmiyor.",
  sigWithdrawn: "İzin geri alındı; Nazar artık imza indirmez. Eldeki imzalar duruyor.",
  engineStateNoSignatures: "İmza yok",
  sigScanBlocked:
    "Dosya ve klasör taraması kapalı: ClamAV'ın zararlı dosyaları tanıması için gereken imzalar henüz yok.",
  sigReportDate: "İmzaların tarihi",
  sigReportOld:
    "Bu taramada kullanılan imzalar eskiydi: {age}. Yeni çıkan tehditler tanınmamış olabilir.",
  sigReportClock:
    "Tarama sırasında bilgisayarın saati imzaların tarihinden gerideydi; imzaların kaç günlük olduğu bilinmiyor.",
  errorSignatureGenerationGone:
    "Tarama başlamadı, çünkü imzalar o sırada değişti. Taramayı yeniden başlatın.",
  consentTitle: "ClamAV imzaları indirilsin mi?",
  consentChanged: "Bu metin değişti; önceki izniniz artık geçerli değil. Lütfen yeniden okuyun.",
  consentWhat: "Ne indirilir",
  consentWhatText:
    "ClamAV'ın bilinen zararlı dosyaları tanımasını sağlayan kayıtlar (imzalar), resmî ClamAV sunucusundan: database.clamav.net. İlk indirme yaklaşık 113 MB'tır. Sonra çoğunlukla yalnız değişen bölüm iner (ölçülen bir günlük değişiklik yaklaşık 10 KB idi); bu olmazsa günlük veritabanı bütün olarak iner (yaklaşık 23 MB).",
  consentLearns: "Sunucu ne öğrenir",
  consentLearnsText:
    "IP adresinizi, işletim sisteminizi, işlemci türünüzü, ClamAV sürümünü, eldeki imzaların tarihini ve bu kuruluma ait, hep aynı kalan rastgele bir numarayı. Yeni imza olup olmadığı önce bir DNS sorgusuyla sorulur; bu sorguyu kullandığınız DNS hizmeti de görür.",
  consentNotSent: "Ne gönderilmez",
  consentNotSentText: "Dosyalarınız, dosya adlarınız ve tarama sonuçlarınız gönderilmez.",
  consentWhen: "Ne zaman",
  consentWhenAutomatic:
    "Şimdi, sonra Nazar açıkken günde bir kez. Başarısız olan bir deneme en erken 4 saat sonra kendiliğinden yinelenir.",
  consentWhenManual: "Şimdi, sonra yalnız siz istediğinizde; günlük denetim kapalı.",
  consentStop:
    "Günlük denetimi istediğiniz an kapatabilir, izni geri alabilirsiniz: Güvenlik sayfası, “ClamAV imzaları” bölümü.",
  consentAgree: "İzin ver ve indir",
  consentDecline: "Şimdi değil",
  withdrawTitle: "Güncelleme izni geri alınsın mı?",
  withdrawStops: "Nazar artık yeni imza sormaz ve indirmez; süren bir güncelleme iptal edilir.",
  withdrawStays:
    "Eldeki imzalar silinmez ve taramalar onlarla sürer. Zamanla eskirler ve yeni çıkan tehditler tanınmayabilir.",
  withdrawConfirm: "İzni geri al",
  withdrawKeep: "Vazgeç",
  unknownApplicationError: "Bilinmeyen uygulama hatası",
  unknownValue: "bilinmiyor",
  themeLabel: "Görünüm",
  themeSystem: "Sistem",
  themeLight: "Açık",
  themeDark: "Koyu",
  openMenu: "Menüyü aç",
  closeMenu: "Menüyü kapat",
} as const;

const en: Record<keyof typeof tr, string> = {
  appSubtitle: "Cybersecurity",
  navHome: "Home",
  navScan: "Scan",
  navRoadmap: "Roadmap",
  navProtection: "Protection",
  navFirewall: "Firewall",
  navVpn: "VPN",
  navQuarantine: "Quarantine",
  navActivity: "Activity Center",
  roadmapNavigationGroup: "Product plan",
  securityCenter: "Security Center",
  localScanService: "Local Agent",
  knownHashDatabase: "Known-hash database",
  componentChecking: "Checking",
  componentRunning: "Running",
  componentActive: "Active",
  componentDemoActive: "Harmless demo active",
  componentUnavailable: "Unavailable",
  componentNeedsAttention: "Needs attention",
  componentOutOfSync: "Reload required",
  localProcessingNote: "Examination runs on this device",
  developmentPreview: "Development preview",
  noActiveProtection: "No active protection",
  buildMetadata: "Version and build information",
  buildLabel: "Build",
  channelDevelopment: "Development",
  channelPreview: "Preview",
  channelStable: "Stable",
  profileDebug: "Debug",
  profileRelease: "Release",
  openScan: "Open scan workspace",
  viewActiveScan: "View active scan",
  selectDatabasePackage: "Select signed hash package",
  selectNewDatabasePackage: "Select a new hash package",
  statusEngineChecking: "Checking the engine",
  statusEngineCheckingTitle: "The scan engine is being checked",
  statusEngineCheckingDescription:
    "The engine's program files and signatures are being verified. You need not do anything; scanning opens by itself when this ends.",
  statusEngineNotConfigured: "Engine not set up",
  statusEngineNotConfiguredTitle: "The scan engine is not set up",
  statusEngineUnavailable: "Engine unavailable",
  statusEngineUnavailableTitle: "The scan engine is unavailable",
  statusEngineUnavailableDescription:
    "ClamAV's files, signatures, or temporary folder could not be verified. Check the folders you set, then check the engine again.",
  statusEngineReady: "Ready to scan",
  statusEngineReadyTitle: "You can scan files and folders",
  statusEngineReadyDescription:
    "The ClamAV engine was checked and is ready. It works only when you start a scan; it does not watch the computer.",
  statusChecking: "Checking",
  statusCheckingTitle: "Preparing on-demand scanning",
  statusCheckingDescription: "The local scanning service and the scan engines are being checked.",
  statusCheckingHint: "Waiting for the scanning components to respond",
  statusSetupRequired: "Hash database not installed yet",
  statusDatabaseRequiredTitle: "A database is required before scanning",
  statusDatabaseRequiredDescription:
    "Nazar requires a signed hash database to compare selected files with SHA-256 hashes of known malicious files. This does not provide real-time protection.",
  statusScanReady: "Limited hash scan available",
  statusScanReadyTitle: "Check files against known hashes",
  statusScanReadyDescription:
    "Select a file or folder. Nazar looks up each eligible file's SHA-256 hash in the active database.",
  statusAttention: "Needs attention",
  statusOfflineTitle: "Scanning service is unavailable",
  statusOfflineDescription:
    "A scan cannot be started right now. Try again; if the problem continues, restart Nazar.",
  statusOfflineHint: "Check the scanning service again",
  statusDatabaseErrorTitle: "Threat database is unavailable",
  statusDatabaseErrorDescription:
    "The database could not be verified, loaded, or matched with the version used by the scanning service.",
  statusDatabaseErrorHint: "Check the threat database again",
  refreshStatus: "Check again",
  selectFileAndScan: "Scan a file",
  selectFolderAndScan: "Scan a folder",
  runHarmlessTestScan: "Run harmless test scan",
  developmentTestPreparing: "Preparing harmless test",
  developmentTestTitle: "Exercise the engine with a safe sample",
  developmentTestDescription:
    "Activates the embedded signed demo package and scans a harmless text file through the real Agent chain. The sample is not malware.",
  developmentTestBoundary:
    "For testing only; it provides no real threat data, active protection, or security guarantee.",
  developmentManualScanBoundary:
    "File and folder scans are off: the content engine (ClamAV) is not set up on this computer. The harmless test scan still works.",
  developmentResultBoundary:
    "This is the expected harmless demo record; it is not a real malware detection or proof of protection.",
  scanStarting: "Selecting target",
  scanQueued: "Queued",
  scanInProgress: "Scan in progress",
  scanStepsTitle: "A scan does these steps in order",
  scanStepList: "Lists the files and calculates their SHA-256 hashes.",
  scanStepHashCompare: "Compares the hashes with the records in the database.",
  scanStepLoad:
    "ClamAV loads its signatures. This mostly takes 10–25 seconds; the numbers do not change meanwhile.",
  scanStepExamine: "ClamAV examines the files, then the result appears.",
  scanStepsUnknown:
    "The engine does not report which step it is in; standing numbers do not mean it is stuck.",
  scanMayLeave: "You may open another screen; the scan goes on. Closing Nazar stops the scan.",
  scanElapsedSeconds: "Elapsed: {seconds} s",
  scanElapsedMinutes: "Elapsed: {minutes} min {seconds} s",
  scanLastReportedFile: "Last reported file",
  cancelScan: "Cancel scan",
  scanCancellationRequested: "Cancellation requested",
  scanWorkspaceTitle: "File and folder scan",
  scanWorkspaceIntro:
    "Nazar examines the files you select on this computer. The result keeps three things apart: what could be examined, what was found, and what was done.",
  contentEngine: "Content engine (ClamAV)",
  engineClamav: "ClamAV engine",
  engineNazarHash: "Nazar hash engine",
  engineStateNotConfigured: "Not set up",
  engineStateChecking: "Being checked",
  engineStateReady: "Ready",
  engineStateUnavailable: "Unavailable",
  engineStateUnknown: "Not known; the scanning service does not answer",
  engineReadyVersion: "Ready · version {version}",
  enginesNow: "Engines available now",
  enginesNowNote: "The engines work only during a scan; they give no continuous protection.",
  hashEngineEmpty: "No records; it can recognize no threat",
  hashEngineDemo: "Recognizes only the harmless test record",
  hashEngineRecords: "Ready · {count} records",
  engineCheckingReason:
    "File and folder scans are still off: the ClamAV engine is being checked. The buttons open by themselves when this ends.",
  engineUnavailableReason:
    "File and folder scans are off: ClamAV's files, signatures, or temporary folder could not be verified. Check the folders, then check the engine again.",
  engineSetupHint:
    "For developers: npm run fetch:clamav downloads the engine and prints these three settings: NAZAR_CLAMAV_ENGINE_DIR, NAZAR_CLAMAV_DB_DIR, NAZAR_CLAMAV_TEMP_DIR. Reopen Nazar after setting them.",
  recheckEngine: "Check the engine again",
  engineRecheckFailed: "The engine could not be checked again.",
  agentVersion: "Scanning service version",
  knownHashes: "known hashes",
  databaseRequiredForScan:
    "Activate a signed threat database first so the scan can produce meaningful results.",
  lastScan: "Last scan",
  currentScan: "Current scan",
  waitingForResult: "Waiting for the result",
  noScanYet: "No scan has been run",
  noScanDescription: "Select a file or folder to begin.",
  scanCancelled: "Scan cancelled",
  scanCancelledDescription: "The selected target was not fully scanned.",
  scanPickerCancelledDescription: "The file or folder picker was closed; no target was scanned.",
  scanTimedOut: "Scan duration limit reached",
  scanTimedOutDescription:
    "The scan stopped after reaching its configured total-duration limit. No result report was produced and no security conclusion should be drawn.",
  scanRejected: "Scan could not start",
  scanRejectedDescription:
    "The selected target could not be scanned because of a security or resource limit.",
  headlineFindingOne: "Finding: 1 file matched a threat record",
  headlineFindingMany: "Findings: {count} files matched threat records",
  headlineFindingAtLeast: "Findings: {count} or more files matched threat records",
  headlineAlsoUnverified: "some content could not be verified",
  headlineAlsoIncomplete: "examination incomplete",
  headlineNoKnownGap: "No findings and no known gap in the examination",
  headlineUnverified: "No findings, but some content could not be verified",
  headlineIncomplete: "No findings, but the examination is incomplete",
  headlineNoFiles: "There was no file to examine in the selected place",
  verdictFinding:
    "Do not open the matched files, and check where they came from. A match can also be a false alarm.",
  verdictUnverified:
    "It could not be verified that some files were looked into completely. This does not mean they are harmful, nor that they are clean.",
  verdictIncomplete:
    "Some content could not be examined, so those files cannot be called clean. The reasons are below.",
  verdictNoFiles: "The folder may be empty. Select another file or folder.",
  coverageHeading: "Coverage: what could be examined",
  coverageSummary: "Fully examined: {examined} of {total} files",
  coverageExamined: "Fully examined",
  coverageExaminedHint: "No known gap",
  coverageStructureVerified: "Archive structure checked",
  coverageStructureVerifiedHint: "No part hidden from the engine was seen in the archive",
  coverageUnverified: "Content could not be verified",
  coverageUnverifiedHint:
    "The engine reported no problem; whether it looked everywhere is not known",
  coveragePartiallyExamined: "Partly examined",
  coveragePartiallyExaminedHint: "Part of the file could not be examined",
  coverageNotExamined: "Not examined",
  coverageNotExaminedHint: "There is no result for the file",
  coverageUnlistedNote:
    "Not every file whose content could not be verified is named in this list (for example ordinary PDF files).",
  coverageEngineProblem:
    "{engine}: {status}. The files this engine should have examined count as a gap.",
  coverageEngineNotConfigured:
    "The content engine is not set up; files were only compared with known hash records.",
  noticedBy: "Noticed by: {sources}",
  sourceNazar: "Nazar's own check",
  sourceClamav: "ClamAV engine",
  findingsHeading: "Finding: what was found",
  findingRule: "Record name",
  findingEngine: "Found by",
  actionHeading: "Action: what was done",
  actionReportOnly:
    "Nothing was done: no file was changed, deleted, or quarantined. Nazar only reports.",
  examinedByHeading: "What examined it: engines and versions",
  engineStatusRan: "Ran",
  engineStatusNotConfigured: "Not set up; did not run",
  engineStatusUnavailable: "Unavailable; did not run",
  engineStatusFailed: "Failed; stopped part-way",
  engineStatusTimedOut: "Ran out of time; stopped part-way",
  engineVersion: "version {version}",
  signatureVersion: "signature version {version}",
  hashEngineNoRecords: "It had no records to compare with",
  developmentScanCompletedDetectionOne: "Expected harmless demo match found",
  developmentScanCompletedDetectionMany: "{count} harmless demo matches found",
  developmentScanCompletedNoMatch: "Harmless demo match was not found",
  developmentDemoNoMatchDescription:
    "The expected demo hash did not match. This indicates only that the engine test failed; it says nothing about the file's safety.",
  noKnownMatchDescription:
    "The examined content matched no known threat record. This does not guarantee the files are safe; new, modified, or unlisted threats may not be detected.",
  filesSeen: "Files listed",
  filesScanned: "Files hashed",
  bytesScanned: "Data read",
  detections: "Findings",
  issues: "Files not fully examined",
  path: "Scanned location",
  reportTruncated:
    "The file lists below were cut at the size limit; the coverage numbers are complete.",
  resultListProgress: "Showing {visible} of {total} entries; {remaining} remaining.",
  resultListComplete: "All {count} returned entries are shown.",
  showMoreResults: "Show {count} more ({remaining} remaining)",
  scopeOfVersion: "Scope of this version",
  scopeOfVersionDescription:
    "Scans files and folders only when you start a scan and reports exact SHA-256 matches. Real-time monitoring, behavioral analysis, automatic quarantine, firewall, and VPN are not available yet.",
  protectionModules: "Protection modules",
  productAreaSecurityName: "Security",
  productAreaSecurityDescription:
    "Scanning, threat database, detection depth, real-time protection, and quarantine",
  productAreaNetworkName: "Network & privacy",
  productAreaNetworkDescription: "Firewall policy, connection visibility, and VPN",
  productAreaIntelligenceDescription:
    "A planned decision layer combining signatures, static analysis, behavior, and measurable machine learning",
  productAreaActivityName: "Activity center",
  productAreaActivityDescription:
    "Local security events, scan history, and auditable decision records",
  productAreaModuleCount: "{count} capabilities",
  openProductArea: "Open area",
  viewRoadmapDetail: "Roadmap details",
  intelligenceBoundaryTitle: "AI-assisted, not AI-dependent",
  intelligenceBoundaryDescription:
    "Nazar Intelligence is planned for M7. It will combine signature, rule, and behavior evidence into an explainable risk score and will not decide to delete files on its own.",
  moduleCount: "{count} modules",
  moduleScannerName: "Scanning Engine",
  moduleScannerDescription: "On-demand exact SHA-256 matching",
  moduleRealtimeName: "Real-Time Protection",
  moduleRealtimeDescription: "Operating-system-specific file sensors",
  moduleFirewallName: "Firewall",
  moduleFirewallDescription: "Application and connection policies",
  moduleVpnName: "VPN",
  moduleVpnDescription: "Secure connectivity and network privacy",
  openRoadmap: "View full roadmap",
  roadmapEyebrow: "M0 → M7 security gates",
  roadmapTitle: "Nazar product roadmap",
  roadmapIntro:
    "Shows the working foundation, the parts in development, and the planned protection layers in the same security-gated order.",
  roadmapTruthNote:
    "Visibility here does not mean a module provides active protection. Only scans you start yourself work today: exact matching with a signed hash database and, in development builds only, the ClamAV engine running as a separate process.",
  roadmapCompletionGate: "Completion gate",
  roadmapDependencies: "Dependencies",
  roadmapRelatedModules: "Related product modules",
  roadmapSource: "Plan source: docs/roadmap.tr.md and docs/roadmap.en.md",
  roadmapPhaseCompleted: "Gate passed",
  roadmapPhaseInProgress: "In development",
  roadmapPhaseNext: "Next phase",
  roadmapPhasePlanned: "Planned",
  roadmapModuleVerified: "Verified",
  roadmapModuleAvailablePreview: "Limited preview",
  roadmapModuleInProgress: "In development",
  roadmapModuleNext: "Next",
  roadmapModulePlanned: "Planned",
  roadmapModuleScope: "Scope to be defined",
  roadmapM0Title: "Contracts and trust boundaries",
  roadmapM0Summary:
    "Architecture, threat model, third-party data policy, IPC boundaries, and a Windows-first portable foundation.",
  roadmapM0Gate: "Turkish and English trust boundaries are documented with the same meaning.",
  roadmapM1Title: "Rust core and Agent",
  roadmapM1Summary:
    "Shared scanning core, versioned protocol, separate Agent process, and database validation layer.",
  roadmapM1Gate: "The Agent answers health requests and safely rejects malformed or unknown IPC.",
  roadmapM2Title: "First real scan",
  roadmapM2Summary:
    "Bounded file and folder scanning, live counters, cancellation, a monotonic total-duration limit, and exact SHA-256 known-hash matching.",
  roadmapM2Gate:
    "A synthetic signature matches, a nonmatching fixture does not, scanning can be cancelled, and the total-duration limit is enforced.",
  roadmapM3Title: "Signed threat database",
  roadmapM3Summary:
    "Ed25519-verified .etdb packages, staging, activation, and rollback preview; production trust-root hardening remains.",
  roadmapM3Gate: "Modified, stale, or incorrectly signed packages cannot be activated.",
  roadmapM4Title: "Desktop integration",
  roadmapM4Summary:
    "Native target selection, real status, cancellation, and database information. A ClamAV-based content engine is attached in development builds (stage 2); the result shows coverage, finding, and action separately.",
  roadmapM4Gate: "The interface reports every successful and failed Agent state accurately.",
  roadmapM5Title: "Detection depth",
  roadmapM5Summary:
    "Nazar's own detection engine is deferred, not cancelled. It continues as the independence track: first the file identities in the ClamAV database, then program sections, and last pattern rules and archives.",
  roadmapM5Gate: "False-positive, miss-rate, and performance benchmarks pass the release gate.",
  roadmapM6Title: "Platform protection",
  roadmapM6Summary:
    "Windows-first real-time protection and quarantine; shared policy engine, firewall adapters, and VPN management over an audited protocol.",
  roadmapM6Gate: "Every platform module passes threat-model, privilege, performance, and rollback reviews.",
  roadmapM7Title: "Nazar Intelligence",
  roadmapM7Summary:
    "Static and behavioral features, local heuristic scoring, optional cloud reputation, and measurable model gates.",
  roadmapM7Gate: "A model is not a protection layer until measured against fixed benign and malicious validation sets.",
  roadmapNoDependency: "Starting phase",
  roadmapDependsM0: "M0",
  roadmapDependsM1: "M1",
  roadmapDependsM0M2: "M0–M2",
  roadmapDependsM1M3: "M1–M3",
  roadmapDependsM0M4: "M0–M4",
  roadmapDependsM0M5: "M0–M5 and the first usable vertical slice",
  roadmapDependsM5M6: "M5, M6 event sources, and a validated dataset",
  roadmapTrustBoundariesName: "Trust boundaries",
  roadmapTrustBoundariesDescription: "Architecture, data policy, and bounded IPC contracts",
  roadmapCoreAgentName: "Core and Agent",
  roadmapCoreAgentDescription: "Platform-independent core and separate local Agent process",
  roadmapOnDemandDescription:
    "Runs only when you start it: exact SHA-256 matching and, in development builds, the ClamAV engine",
  roadmapThreatDatabaseName: "Threat database",
  roadmapThreatDatabaseDescription: "Signed-package verification, staging, activation, and rollback",
  roadmapDesktopName: "Desktop integration",
  roadmapDesktopDescription: "Native selection, real status, cancellation, and results workspace",
  roadmapActivityName: "Activity and events",
  roadmapActivityDescription: "Local history, filtering, and retention scope still need definition",
  roadmapDetectionName: "Detection depth",
  roadmapDetectionDescription:
    "Nazar's own engine (deferred): pattern, executable, archive, and document analysis",
  roadmapRealtimeDescription: "Windows, Linux fanotify, and macOS Endpoint Security sensors",
  roadmapQuarantineName: "Quarantine",
  roadmapQuarantineDescription: "Safe object isolation and auditable quarantine records",
  roadmapFirewallDescription: "Shared policy engine and adapters beginning with Windows WFP",
  roadmapVpnDescription: "Audited VPN protocol management without inventing a new protocol",
  roadmapIntelligenceName: "Nazar Intelligence",
  roadmapIntelligenceDescription: "Heuristic and behavioral analysis with optional cloud reputation",
  stateFoundation: "In development",
  statePlanned: "Roadmap",
  liveStatus: "Component status",
  scanMethod: "Scan method",
  contentAndHashMatching: "ClamAV signatures and exact SHA-256",
  signatureSources: "Signature sources",
  exactHashMatching: "Exact SHA-256 matching",
  databaseTrust: "Database trust profile",
  trustDevelopmentDemo: "Pinned development demo",
  trustPreview: "Preview signing root",
  trustStable: "Stable signing root",
  databasePackageDigest: "Active package SHA-256 digest",
  databaseNotInstalled: "Not installed yet",
  technicalDetails: "Technical details",
  databaseActivating: "Activating",
  databaseActivationSucceeded: "The database was verified and is active.",
  databaseAgentRestartFailed:
    "The database is active, but the scanning service could not be restarted.",
  databaseActivationRejected: "The package was not verified or activated.",
  databaseActivationCancelled: "The database picker was closed; no package was activated.",
  releaseSequence: "Release sequence",
  activeSignatures: "Known hashes",
  databaseVersion: "Database version",
  loading: "Preparing Nazar",
  startupErrorTitle: "Nazar could not start",
  startupError: "Local scanning components could not initialize.",
  startupErrorHint: "Close and reopen Nazar.",
  technicalError: "Technical error",
  databaseOperationFailed: "The database operation could not be completed.",
  scanGaveNoResult: "The scan gave no result",
  scanOperationFailed: "The scan could not be completed, so nothing can be said about the selected place. You can try again.",
  issueAdditionalStreams:
    "Hidden extra data lies beside the visible content (NTFS data stream); it was not examined",
  issueDepthLimitReached: "The folder is too deep; some subfolders were not entered",
  issueEntryUnavailable: "An item in the folder could not be accessed",
  issueFileChanged: "The file changed while it was read",
  issueFileTooLarge: "The file is larger than the size limit",
  issueFileUnavailable:
    "The file could not be opened; permission may be missing or another program may be using it",
  issueLinkOrReparsePointSkipped: "A link to another place; Nazar does not follow links",
  issueMetadataUnavailable: "The file's size and date could not be read",
  issueUnsupportedFileType: "Not an ordinary file (for example a device)",
  issueDamagedArchive: "The archive is damaged or cut off; it could not be read completely",
  issueEmbeddedArchive:
    "The file contains an archive (for example an installer); it is not known whether all of it was examined",
  issueEncryptedContent: "Password-protected content; it cannot be examined without the password",
  issueInconsistentArchive:
    "The archive's records contradict each other; programs may see different content in it",
  issueInspectionFailed: "The file's structure could not be checked",
  issueLimitExceeded: "The size or number of its contents exceeds the engine's limit",
  issueUnsupportedCompression: "It uses a compression method the engine cannot open",
  issueUnsupportedContainer: "This archive type (RAR) cannot be opened",
  issueZip64Entry: "Large-archive format (ZIP64); the engine may skip that part",
  issueChangedDuringScan: "The file changed during the scan; the result no longer counts for it",
  issueEngineError: "The engine failed on this file",
  issueEngineInterrupted: "The engine stopped before finishing this file",
  issueEngineNoResult: "The engine gave no result for this file",
  issueEngineSkipped: "The engine skipped this file",
  issueUnreadable: "The engine could not read the file",
  issueUnsupportedPath: "This name or path cannot be opened safely or passed to the engine",
  issueUnknown: "A reason this version of Nazar does not know",
  errorAgentBusy: "The scanning service is busy with another operation",
  errorUnauthorized: "The scan request could not be authenticated",
  errorUnsupportedProtocol: "The scanning service version is incompatible",
  errorInvalidRequest: "The scan request is invalid",
  errorInvalidPath: "The selected path is invalid",
  errorFrameTooLarge: "The scan request exceeds the size limit",
  errorScanCancelled: "The scan was cancelled",
  errorScanFailed: "The scanning operation failed",
  errorScanLimitExceeded: "The scan exceeded a resource limit",
  errorScanTimedOut: "The scan exceeded its total-duration limit",
  errorUnknown: "The scan could not start",
  sigTitle: "ClamAV signatures",
  sigWhat:
    "A signature is a record that identifies a known harmful file; ClamAV compares the files you scan with these records.",
  sigOpen: "Signature updates",
  sigDated: "dated {date}",
  sigAgeToday: "less than 1 day old",
  sigAgeOne: "1 day old",
  sigAgeMany: "{count} days old",
  sigAge: "{age}",
  sigAgeSentence: "The signatures are {age}.",
  sigLineNone: "None",
  sigLineUpdating: "Updating",
  sigLineAgeUnknown: "Age not known",
  sigLineFailed: "the last attempt to update failed",
  sigStateLoading: "Asking for the state of the signatures.",
  sigStateNone: "There are no signatures yet, so file and folder scans are off.",
  sigStateNotKept: "The signatures are not kept up to date: there is no permission to download.",
  sigStateNoDate: "The date of the signatures is not known.",
  sigStateNewest: "The signatures are {age}; at the last check the server had nothing newer.",
  sigStateOld: "The signatures are old: {age}. New threats may not be recognised.",
  sigStateOldNewest:
    "The signatures are old: {age}. At the last check, however, the server had nothing newer.",
  sigHomeNeededTitle: "Scanning needs the ClamAV signatures",
  sigHomeNoneTitle: "Scanning is not possible: there are no ClamAV signatures",
  sigHomePreparingTitle: "The ClamAV signatures are being prepared",
  sigHomeNotKeptTitle: "The ClamAV signatures are not kept up to date",
  sigHomeClockTitle: "The computer's clock seems to be wrong",
  sigHomeOldTitle: "The ClamAV signatures are old: {age}",
  sigNothingWithoutConsent: "Nazar downloads no signatures without your permission.",
  sigConsentOutdated:
    "The text you agreed to has changed; downloading signatures needs your permission again.",
  sigConsentMismatch:
    "Nazar's program parts do not match, so permission cannot be asked for and nothing is downloaded. Install Nazar again.",
  sigOpensByItself: "Scanning opens by itself when this ends.",
  sigScanStillPossible: "You can scan.",
  sigMayDownload: "You can download the signatures now.",
  sigOldRisk: "New threats may not be recognised; you can still scan.",
  sigOldButNewest: "At the last check the server had nothing newer; you need not do anything.",
  sigUpdateAdvice: "Update the signatures now.",
  homeScanIncomplete:
    "Some content could not be examined, so those files cannot be called clean. The reasons are on the scan screen.",
  sigAskDownload: "Download signatures…",
  sigAskUpdates: "Allow updates…",
  sigUpdateNow: "Update now",
  sigCancel: "Cancel",
  sigCancelling: "Cancelling",
  sigAutomatic: "Check by itself once a day while Nazar is open",
  sigAutomaticOff: "Off; the signatures are checked only when you choose “Update now”.",
  sigWithdraw: "Withdraw permission…",
  sigFactDate: "Date of the signatures",
  sigFactVersions: "Databases",
  sigFactCheck: "Last proven check",
  sigFactAttempt: "Last attempt",
  sigCheckNever: "None yet",
  sigCheckedNothingNewer: "{time} · nothing newer existed",
  sigDatabaseMain: "main",
  sigDatabaseDaily: "daily",
  sigDatabaseBytecode: "bytecode",
  sigDatabaseVersion: "{name}: version {version}",
  sigFactGeneration: "Generation",
  sigFactCodes: "Codes",
  sigFactSuccess: "Last new signatures",
  sigKept: "The present signatures stay in use.",
  sigMayWork:
    "You can go on working and scanning. Closing Nazar stops the update and does not harm the present signatures.",
  sigMayWorkNoScan:
    "You can go on working; scanning opens when the signatures are ready. Closing Nazar stops the update.",
  sigNothingToDo: "You need not do anything.",
  sigRetryAuto: "Nazar tries again by itself while it is open; you can also try with “Update now”.",
  sigRetryManual: "Choose “Update now” to try again.",
  sigMustWait: "The server or Nazar is pausing updates; earliest next try: {time}.",
  sigCheckedRecently:
    "Checked a short while ago, nothing newer existed; earliest next check: {time}.",
  sigUpdatesAvailable: "The signatures can be updated.",
  sigUpdatesChecking:
    "The engine and the signatures are being checked; updating opens when this ends.",
  sigUpdatesEngineNotConfigured:
    "The ClamAV engine is not set up on this computer; no signatures are used.",
  sigUpdatesEngineUnavailable:
    "The signatures cannot be updated because the ClamAV engine is unavailable. First check the engine again on the home page.",
  sigUpdatesDeveloperFolder:
    "The signatures come from the developer's own folder; Nazar does not update that folder.",
  sigUpdatesUpdaterMissing:
    "The signatures cannot be updated: ClamAV's update program is missing or was altered. Install the ClamAV files again and reopen Nazar.",
  sigUpdatesStoreUnavailable:
    "The folder that holds the signatures cannot be opened. Check the disk and the folder permissions, then reopen Nazar.",
  sigStepIdle: "No update is running now.",
  sigStepChecking: "The update is being prepared.",
  sigStepDownloading:
    "The server is asked for new signatures; if there are any, they are downloaded.",
  sigStepWaitingForScan:
    "New signatures have arrived; they are tested when the running scan has ended.",
  sigStepVerifying: "The new signatures are tested with the scan engine before they are used.",
  sigStepActivating: "The new signatures are being taken into use.",
  sigStepGoingBack:
    "The engine could not load the present signatures; Nazar is going back to the previous ones.",
  sigOutcomeUpdated: "New signatures were downloaded, tested and are in use.",
  sigOutcomeUpdatedNotNewest:
    "New signatures are in use, but the server had announced still newer ones than it delivered. You need not do anything.",
  sigOutcomeAlreadyCurrent: "Checked; the server has nothing newer.",
  sigOutcomeWaiting: "The server was not asked, because the waiting time is not over.",
  sigOutcomeFailed: "The update failed.",
  sigFailureOffline:
    "The update failed: the internet or the update server could not be reached. Check your internet connection.",
  sigFailureConnectionFailed:
    "The update failed: the connection to the server could not be made or broke off. If this goes on, check your internet connection and your firewall.",
  sigFailureServerRefused:
    "The update failed: the server turned the request down for now. You need not do anything.",
  sigFailureServerError:
    "The update failed: the server gave an unexpected answer. You need not do anything.",
  sigFailurePatchUnavailable:
    "The update failed: the server does not yet hand out the new part it has announced. You need not do anything.",
  sigFailureDamagedData:
    "The update failed: the downloaded data was damaged or could not be verified, so it was not used. You need not do anything.",
  sigFailureLowerVersion:
    "The update failed: the server delivered older signatures; they were not used. You need not do anything.",
  sigFailureRefusedGeneration:
    "The signatures on the server are not used because they did not work in the engine; the next newer ones will be taken. You need not do anything.",
  sigFailureNotEnoughSpace:
    "The update failed: there is not enough free disk space. Free at least 1 GB.",
  sigFailureCancelled: "The update was cancelled; nothing was changed.",
  sigFailureTimedOut:
    "The update failed: it did not end within the time limit and was stopped. If your internet connection is slow, try later.",
  sigFailureUpdaterNotTrusted:
    "The update was not started: ClamAV's update program is missing or was altered. Install the ClamAV files again.",
  sigFailureScannerFailed:
    "The update failed: the new signatures could not be tested with the engine, so they were not used. Close programs that use much memory and try again.",
  sigFailureBusy:
    "The update did not start: another Nazar is updating at the same time. Wait until it has ended.",
  sigFailureStoreFailed:
    "The update failed: the signatures could not be read or saved on this computer. Check the disk and the folder permissions.",
  sigFailureUnknown:
    "The result of the update is not known; no new signatures were taken into use. If this goes on, report the code in the technical details.",
  sigClockBeforeBuildDate:
    "The computer's clock is behind the date of the signatures, so their age cannot be told. Check the date and time settings.",
  sigClockRanBackwards:
    "The computer's clock seems to have been set back, so the age of the signatures cannot be told. Check the date and time settings.",
  sigNoticeFellBack:
    "The signatures in use were missing or damaged; Nazar took the intact ones it had. You need not do anything.",
  sigNoticeStateLost:
    "The records of earlier updates could not be read; the time of the last check is not known. You need not do anything.",
  sigNoticeStateNotSaved:
    "The record of the update could not be written; after Nazar is reopened the last check may be missing. Check the free disk space.",
  sigNoticeLeftoversRemain:
    "Temporary files of an earlier update could not be deleted. They only take up space; you need not do anything.",
  sigWentBackPrevious:
    "The engine could not load the new signatures. Nazar went back to the previous ones and uses them; you need not do anything.",
  sigWentBackNoneLeft:
    "The engine could not load the present signatures and there are no others to go back to. They have to be downloaded again.",
  sigWentBackKept:
    "In one scan the signatures could not be loaded; when tested again they worked and stay in use. Repeat that scan.",
  sigWentBackFailed:
    "In one scan the signatures could not be loaded, and going back to the previous ones could not be verified; nothing was changed. Repeat the scan.",
  sigAnswerStarted: "The update has started.",
  sigAnswerAlreadyRunning: "An update is already running.",
  sigAnswerNotAgreed: "Nothing was downloaded, because there is no valid permission.",
  sigAnswerUpdatesUnavailable: "The update did not start; the signatures cannot be updated now.",
  sigAnswerAgentBusy:
    "The update did not start: the scanning service is doing other work on the signatures. Try again in a moment.",
  sigNotAvailable: "This version of Nazar has no signature updates.",
  sigErrorSettingsUnavailable:
    "The update settings could not be read; whether permission was given is not known. Close and reopen Nazar.",
  sigErrorSettingsNotSaved:
    "The setting could not be saved and was not changed. Check the free disk space.",
  sigErrorAgentUnavailable:
    "The scanning service does not answer; the state of the signatures is not known now.",
  sigErrorConsentNotSaved:
    "The permission could not be saved; nothing was downloaded. Check the free disk space and try again.",
  sigErrorWithdrawalNotSaved:
    "The permission is withdrawn, but this could not be saved. After Nazar is reopened the old permission may be there again; then withdraw it once more.",
  sigErrorWithdrawalNotConfirmed:
    "The permission is withdrawn, but it could not be confirmed that the running update has stopped. Close Nazar to be sure.",
  sigErrorAutomaticOffNotSaved:
    "The daily check is off now, but this could not be saved. It may be on again after Nazar is reopened.",
  sigErrorCancelNotConfirmed:
    "It could not be confirmed that the update has stopped. Close Nazar to be sure.",
  sigErrorCheckNotConfirmed:
    "The scanning service did not answer; it could not be confirmed that the update has started. Try again.",
  sigErrorUnknown: "The action could not be completed; the reason is not known.",
  sigWithdrawn:
    "The permission is withdrawn; Nazar downloads no more signatures. The present ones stay.",
  engineStateNoSignatures: "No signatures",
  sigScanBlocked:
    "File and folder scans are off: the signatures ClamAV needs to recognise harmful files are not there yet.",
  sigReportDate: "Date of the signatures",
  sigReportOld:
    "The signatures used in this scan were old: {age}. New threats may not have been recognised.",
  sigReportClock:
    "During the scan the computer's clock was behind the date of the signatures; their age is not known.",
  errorSignatureGenerationGone:
    "The scan did not start, because the signatures changed at that moment. Start the scan again.",
  consentTitle: "Download the ClamAV signatures?",
  consentChanged:
    "This text has changed; your earlier permission no longer counts. Please read it again.",
  consentWhat: "What is downloaded",
  consentWhatText:
    "The records (signatures) by which ClamAV recognises known harmful files, from the official ClamAV server: database.clamav.net. The first download is about 113 MB. Later mostly only the changed part is fetched (one day's change that was measured was about 10 KB); if that is not possible, the daily database is fetched whole (about 23 MB).",
  consentLearns: "What the server learns",
  consentLearnsText:
    "Your IP address, operating system, processor type, the ClamAV version, the date of the signatures you have, and a random number of this installation that stays the same. Whether there is anything new is first asked by a DNS query, which the DNS service you use also sees.",
  consentNotSent: "What is not sent",
  consentNotSentText: "Your files, your file names and your scan results are not sent.",
  consentWhen: "When",
  consentWhenAutomatic:
    "Now, then once a day while Nazar is open. An attempt that failed is repeated by itself after 4 hours at the earliest.",
  consentWhenManual: "Now, then only when you ask for it; the daily check is off.",
  consentStop:
    "You can switch the daily check off and withdraw the permission at any time: Security page, section “ClamAV signatures”.",
  consentAgree: "Allow and download",
  consentDecline: "Not now",
  withdrawTitle: "Withdraw the permission for updates?",
  withdrawStops:
    "Nazar no longer asks for or downloads new signatures; a running update is cancelled.",
  withdrawStays:
    "The present signatures are not deleted and scans go on with them. They grow old, and new threats may not be recognised.",
  withdrawConfirm: "Withdraw permission",
  withdrawKeep: "Keep it",
  unknownApplicationError: "Unknown application error",
  unknownValue: "unknown",
  themeLabel: "Appearance",
  themeSystem: "System",
  themeLight: "Light",
  themeDark: "Dark",
  openMenu: "Open menu",
  closeMenu: "Close menu",
};

const translations = { tr, en };

export type TranslationKey = keyof typeof tr;
export const LANGUAGE_STORAGE_KEY = "nazar.language";
const LEGACY_LANGUAGE_STORAGE_KEY = "ergenekon.language";

export function detectLanguage(): Language {
  const savedLanguage = window.localStorage.getItem(LANGUAGE_STORAGE_KEY);
  if (savedLanguage === "tr" || savedLanguage === "en") return savedLanguage;

  // Migrate the pre-rename preference once, then keep only the Nazar key.
  // Yeniden adlandırma öncesindeki tercihi bir kez taşı, ardından yalnız Nazar anahtarını tut.
  const legacyLanguage = window.localStorage.getItem(LEGACY_LANGUAGE_STORAGE_KEY);
  if (legacyLanguage === "tr" || legacyLanguage === "en") {
    window.localStorage.setItem(LANGUAGE_STORAGE_KEY, legacyLanguage);
    window.localStorage.removeItem(LEGACY_LANGUAGE_STORAGE_KEY);
    return legacyLanguage;
  }
  return window.navigator.language.toLowerCase().startsWith("tr") ? "tr" : "en";
}

export function translate(
  language: Language,
  key: TranslationKey,
  variables: Record<string, string | number> = {},
): string {
  return Object.entries(variables).reduce(
    (text, [name, value]) => text.replace(`{${name}}`, String(value)),
    translations[language][key],
  );
}
