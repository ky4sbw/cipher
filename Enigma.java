package cipher;

import static java.awt.Font.MONOSPACED;
import static java.lang.Short.MAX_VALUE;
import static javax.swing.GroupLayout.DEFAULT_SIZE;
import static javax.swing.GroupLayout.PREFERRED_SIZE;
import static javax.swing.GroupLayout.Alignment.BASELINE;
import static javax.swing.GroupLayout.Alignment.LEADING;
import static javax.swing.GroupLayout.Alignment.TRAILING;
import static javax.swing.LayoutStyle.ComponentPlacement.RELATED;
import static javax.swing.LayoutStyle.ComponentPlacement.UNRELATED;

import java.awt.Font;
import java.awt.Window;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.UnsupportedEncodingException;
import java.math.BigInteger;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Provider.Service;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ServerSocketFactory;
import javax.net.SocketFactory;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.swing.DefaultComboBoxModel;
import javax.swing.GroupLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JMenuItem;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.X509Extensions;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;
import org.bouncycastle.operator.bc.BcRSAContentSignerBuilder;
import org.bouncycastle.x509.extension.AuthorityKeyIdentifierStructure;
import org.bouncycastle.x509.extension.SubjectKeyIdentifierStructure;

//	Bundle-Version: 1.49
//	Bundle-Name: bcpkix
//	Trusted-Library: true
//	Ant-Version: Apache Ant 1.6.5
//	Originally-Created-By: 1.5.0_08-b03 (Sun Microsystems Inc.)
//	Bundle-ManifestVersion: 2
//	Bundle-SymbolicName: bcpkix
//	Tool: Bnd-1.30.0
//	Specification-Vendor: BouncyCastle.org
//	Extension-Name: org.bouncycastle.bcpkix
//	Implementation-Version: 1.49.0
//	Implementation-Vendor: BouncyCastle.org
//
//	Bundle-Version: 1.49
//	Bundle-Name: bcprov
//	Trusted-Library: true
//	Ant-Version: Apache Ant 1.6.5
//	Originally-Created-By: 1.5.0_08-b03 (Sun Microsystems Inc.)
//	Bundle-ManifestVersion: 2
//	Bundle-SymbolicName: bcprov
//	Tool: Bnd-1.30.0
//	Specification-Vendor: BouncyCastle.org
//	Extension-Name: org.bouncycastle.bcprovider
//	Implementation-Version: 1.49.0
//	Implementation-Vendor: BouncyCastle.org


@SuppressWarnings("deprecation")
public final class Enigma {

	//	this file contains the definitions of many classes. it needs java 6 or 7 and it
	//	links to two libraries (see comments above).
	//	there is more functionality in this code than is exposed through the GUI.
	//	there are no command line options.
	//	
	//	the purpose here is to demonstrate the de novo creation of a keypair, public
	//	(x509) cert based on the keypair, certificate signing request, and a signed
	//	cert (signed by some other certificate).
	//	
	//	also given is an example of how to work with the java.security.KeyStore entity (it
	//	has a poorly designed API).
	//	an example exists showing how to use encrypted sockets to power a full duplex text
	//	messaging application (the Talker).
	//	
	//	there is no simple cut-and-paste action that will give Layer7 client programmers
	//	what they need in order to communicate securely with the Layer7 server. also, there
	//	is not enough code/comments in this file to educate anybody about this topic. read
	//	RFC docs and study the APIs. it's a big and nuanced subject.
	//	
	//	do not use this code as is to generate cryptographic entities for use in any other
	//	context. understand what you need to do, consult how this code works, then write
	//	a custom solution. also, if the bouncycastle libraries will be used then acquire
	//	and vet them. don't download them casually from unknown sources... there could be
	//	malicious code hiding in them.
	//	
	//	this code is static-y and has shared global variables on purpose.

	static {
		Security.addProvider(new BouncyCastleProvider());
	}
	static volatile SecureRandom SR = new SecureRandom("john smallberries".getBytes());
	static final void init() {
		Enigma.SR = new SecureRandom("john smallberries".getBytes());
	}

	static PrintStream oldOut = System.out;
	static final long MS = 0x14aa3dd5880L;
	static final KeyStore.PasswordProtection PW = new KeyStore.PasswordProtection("pw".toCharArray());
	static final String HOME = System.getProperty("user.home") + File.separator;

	static final String[][] stores = {
		//	for serializing keystores, unused here
		{"client_ks.jks", "pw"} ,
		{"client_ts.jks", "pw"} ,
		{"server_ks.jks", "pw"} ,
		{"server_ts.jks", "pw"}
	};
	static final String[][] subjects = {
		//	for demonstrating cert chains
		{"general"   , "a0", "b0", "c0"} ,
		{"colonel"   , "a1", "b1", "c1"} ,
		{"major"     , "a2", "b2", "c2"} ,
		{"captain"   , "a3", "b3", "c3"} ,
		{"lieutenant", "a4", "b4", "c4"} ,
		{"sergeant"  , "a5", "b5", "c5"} ,
		{"corporal"  , "a6", "b6", "c6"} ,
		{"private"   , "a7", "b7", "c7"}
	};
	static final Object[][] talkerEndpoints = {
		{"127.0.0.1", 4444, null} ,
		{"127.0.0.1", 4445, null}
	};

	static final Set<WrappedKeyStore> keystores = new TreeSet<WrappedKeyStore>();

	static final KeyPair[] issuerKP = new KeyPair[1];
	static final Cryptography.Name[] issuer = new Cryptography.Name[1];
	static final X509Certificate[] issuerPubCert = new X509Certificate[1];
	static final WrappedKeyStore[] issuerKeyStore = new WrappedKeyStore[1];
	static final WrappedKeyStore[] issuerTrustStore = new WrappedKeyStore[1];

	static final KeyPair[] subjectKP = new KeyPair[1];
	static final Cryptography.Name[] subject = new Cryptography.Name[1];
	static final X509Certificate[] subjectPubCert = new X509Certificate[1];
	static final WrappedKeyStore[] subjectKeyStore = new WrappedKeyStore[1];
	static final WrappedKeyStore[] subjectTrustStore = new WrappedKeyStore[1];
	@SuppressWarnings("restriction")
	static final sun.security.pkcs.PKCS10[] subjectPKCS10 = new sun.security.pkcs.PKCS10[1];
	static final X509Certificate[] subjectSignedPubCert = new X509Certificate[1];

	static class SSL {

		//	this acts as a bridge between the application-agnostic PKIX/x509
		//	world and the generic application called SSL/TLS. java's network
		//	stack uses the cryptographic entities in the various stores to
		//	fire up socket connections between parties.

		KeyStore ks;
		KeyStore ts;
		KeyManagerFactory kmf;
		TrustManagerFactory tmf;
		SSLContext context;

		SSL(KeyStore keyStore, KeyStore trustStore) throws Exception {
			ks = keyStore;
			ts = trustStore;

			kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());	//"SunX509"
			kmf.init (ks, Enigma.PW.getPassword());
			KeyManager[] keyManagers = kmf.getKeyManagers();

			tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
			tmf.init (ts);
			TrustManager[] trustManagers = tmf.getTrustManagers();

			context = SSLContext.getInstance("TLS");
			context.init(keyManagers, trustManagers, Enigma.SR);
		}
	}

	static class WrappedKeyStore implements Comparable<WrappedKeyStore> {

		//	this exists because the KeyStore api is weird.
		//	this tries to explain that api.

		File f;
		String pw;
		KeyStore k;
		String id;

		WrappedKeyStore() throws Exception {
			this.id = "" + Math.abs(Enigma.SR.nextLong());
			this.pw = Enigma.PW.toString();
		}

		WrappedKeyStore(File f, String pw) throws Exception {
			this();
			this.f = f;
			this.pw = pw;
		}

		public int compareTo(WrappedKeyStore that) {
			return this.id.compareTo(that.id);
		}

		void create() throws Exception {
			k = KeyStore.getInstance("JKS");
			k.load(null, pw.toCharArray());
		}

		String[] listAliases() {
			List<String> ret = new ArrayList<String>();
			try {
				Enumeration<String> enm = k.aliases();
				while (enm.hasMoreElements())
					ret.add(enm.nextElement());
			}
			catch (KeyStoreException e) {
				e.printStackTrace();
			}
			return ret.toArray(new String[ret.size()]);
		}

		Certificate getCert(String alias) {
			try {
				return k.getCertificate(alias);
			}
			catch (KeyStoreException e) {
				e.printStackTrace();
			}
			return null;
		}

		@SuppressWarnings("unused")
		private void doNotCallThisMethod_various() throws Exception {
			Provider p = k.getProvider();
			String typeOfStore = k.getType();

			boolean b0 = k.containsAlias("alias");
			boolean b1 = k.entryInstanceOf("alias", KeyStore.Entry.class);
			boolean b2 = k.isCertificateEntry("alias");
			boolean b3 = k.isKeyEntry("alias");

			java.util.Date date = k.getCreationDate("alias");

			Certificate cert = k.getCertificate("alias");
			Certificate[] ca = k.getCertificateChain("alias");

			//	Returns the key associated with the given alias, using the given password
			//	to recover it. The key must have been associated with the alias by a call
			//	to setKeyEntry, or by a call to setEntry with a PrivateKeyEntry or SecretKeyEntry. 
			//
			Key key = k.getKey("alias", Enigma.PW.getPassword());

			KeyStore.Entry ent = k.getEntry("alias", Enigma.PW);

			Enumeration<String> enm = k.aliases();
			String alias = k.getCertificateAlias(cert);

			k.deleteEntry("alias");

			//	trusted cert
			//
			k.setCertificateEntry("alias", cert);

			SecretKeyFactory skf = SecretKeyFactory.getInstance("RSA");
			SecretKey secretKey = skf.generateSecret(new SecretKeySpec(new byte[]{}, "RSA"));

			//	shortcut methods
			//
			KeyStore.SecretKeyEntry          ske = new KeyStore.SecretKeyEntry(secretKey);
			KeyStore.TrustedCertificateEntry tce = new KeyStore.TrustedCertificateEntry(cert);
			KeyStore.PrivateKeyEntry         pke = new KeyStore.PrivateKeyEntry(new KeyPair(null,null).getPrivate(), new Certificate[]{});
			k.setEntry("alias", ske, Enigma.PW);
			k.setEntry("alias", tce, null);
			k.setEntry("alias", pke, Enigma.PW);

			//	if key instanceof PrivateKey then X509 must be in Certificate[]
			//	if keystore instanceof JKS then key must be encoded as an EncryptedPrivateKeyInfe (as defined in PKCS#8 standard)
			//
			k.setKeyEntry("alias", key.getEncoded(),                          new Certificate[]{});
			//	if key instanceof PrivateKey then X509 must be in Certificate[]
			//
			k.setKeyEntry("alias", key,              Enigma.PW.getPassword(), new Certificate[]{});
		}

		@SuppressWarnings("unused")
		private void doNotCallThisMethod_SetKeyEntry(String alias, byte[] key, Certificate[] chain) throws Exception {
			//	ignore this method.
			//	use setEntry()
			k.setKeyEntry(alias, key, chain);
		}

		@SuppressWarnings("unused")
		private void doNotCallThisMethod_SetKeyEntry(String alias, PrivateKey key, Certificate[] chain) throws Exception {
			//	ignore this method.
			//	use setEntry()
			k.setKeyEntry(alias, key, Enigma.PW.getPassword(), chain);
		}

		private void add(String alias, KeyStore.Entry entry, KeyStore.PasswordProtection protParam) throws Exception {
			k.setEntry(alias, entry, protParam);
		}

		void addPrivateKeyEntry(String alias, PrivateKey pk, Certificate[] cert) {

			//	this is misleading. you can't store only a private key. it is useless
			//	without the public key. the public key is found in one of the elements
			//	of the Certificate[]. the cert also contains the X500 Name, validity
			//	date interval, and anything else you want to tack onto it.
			try {
				KeyStore.PrivateKeyEntry pke = new KeyStore.PrivateKeyEntry(pk, cert);
				this.add(alias, pke, Enigma.PW);
			}
			catch (Exception e) {
				e.printStackTrace();
			}
		}
		KeyStore.PrivateKeyEntry getPrivateKeyEntry(String alias) {
			try {
				if (k.containsAlias(alias) && k.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) {

					KeyStore.PrivateKeyEntry pke = (KeyStore.PrivateKeyEntry)k.getEntry(alias, Enigma.PW);
//					pke.getCertificate();	//	gets index 0 of cert[]
//					pke.getCertificate().getEncoded();
//					pke.getCertificate().getType();
//					pke.getCertificate().verify(pke.getCertificate().getPublicKey(), k.getProvider().getName());
//					pke.getCertificate().verify(pke.getCertificate().getPublicKey());
//
//					pke.getCertificate().getPublicKey();
//					pke.getCertificate().getPublicKey().getAlgorithm();
//					pke.getCertificate().getPublicKey().getEncoded();
//					pke.getCertificate().getPublicKey().getFormat();
//
//					pke.getPrivateKey();
//					pke.getPrivateKey().getAlgorithm();
//					pke.getPrivateKey().getEncoded();
//					pke.getPrivateKey().getFormat();
//
//					pke.getCertificateChain();
					return pke;
				}
			}
			catch (Exception e) {
				e.printStackTrace();
			}
			return null;
		}
		List<KeyStore.PrivateKeyEntry> getAllPrivateKeyEntry() {
			List<KeyStore.PrivateKeyEntry> ret = new ArrayList<KeyStore.PrivateKeyEntry>();
			for (String alias: this.listAliases()) {
				KeyStore.Entry ent = this.getPrivateKeyEntry(alias);
				if (ent != null) {
					System.out.println("adding");
					ret.add((KeyStore.PrivateKeyEntry)ent);
				}
			}
			return ret;
		}

		void addSecretKeyEntry(String alias, SecretKey secretKey) {
			//	this is not applicable to RSA keypair & their certs
			//
			try {
				KeyStore.SecretKeyEntry ske = new KeyStore.SecretKeyEntry(secretKey);
				this.add(alias, ske, Enigma.PW);
			}
			catch (Exception e) {
				e.printStackTrace();
			}
		}
		KeyStore.SecretKeyEntry getSecretKeyEntry(String alias) {

			//	this is not applicable to RSA keypair & their certs
			//
			try {
				if (k.containsAlias(alias) && k.entryInstanceOf(alias, KeyStore.SecretKeyEntry.class)) {
					KeyStore.SecretKeyEntry ske = (KeyStore.SecretKeyEntry)k.getEntry(alias, Enigma.PW);
					ske.getSecretKey();
					return ske;
				}
			}
			catch (Exception e) {
				e.printStackTrace();
			}
			return null;
		}

		void addTrustedCertificateEntry(String alias, X509Certificate cert) {

			//	adding a cert means it is trusted. it does not
			//	mean that the cert is a root CA. any cert can be added.
			//	trusted entries have no password protection. the decision
			//	to trust something is made by a human; there is no other
			//	criterion. something is trusted because you say it is.
			//
			try {
				KeyStore.TrustedCertificateEntry tce = new KeyStore.TrustedCertificateEntry(cert);
				//	trusted certificates have no password protection
				this.add(alias, tce, null);
			}
			catch (Exception e) {
				e.printStackTrace();
			}
		}
		KeyStore.TrustedCertificateEntry getTrustedCertificateEntry(String alias) {

			try {
				if (k.containsAlias(alias) && k.entryInstanceOf(alias, KeyStore.TrustedCertificateEntry.class)) {
					//	trusted certificates have no password protection
					KeyStore.TrustedCertificateEntry tce = (KeyStore.TrustedCertificateEntry)k.getEntry(alias, null);
					tce.getTrustedCertificate();
					return tce;
				}
			}
			catch (Exception e) {
				e.printStackTrace();
			}
			return null;
		}
		List<KeyStore.TrustedCertificateEntry> getAllTrustedCertificateEntry() {
			List<KeyStore.TrustedCertificateEntry> ret = new ArrayList<KeyStore.TrustedCertificateEntry>();
			for (String alias: this.listAliases()) {
				KeyStore.Entry ent = this.getPrivateKeyEntry(alias);
				if (ent != null)
					ret.add((KeyStore.TrustedCertificateEntry)ent);
			}
			return ret;
		}

		boolean isTrusted(X509Certificate x) {
			try {
				return k.getCertificateAlias(x) != null;
			}
			catch (KeyStoreException e) {
				e.printStackTrace();
			}
			return false;
		}

		static void addStoreToSet(WrappedKeyStore wks) {
			Enigma.keystores.add(wks);
		}
	}

	static class Sckts {

		static class Server {

			ListenerLoop loop;

			static class ListenerLoop extends Thread {

				private final ServerSocket _persistent_server_socket_;
				private final String tn;
				private final JTextArea jta;
				static class Handler implements Runnable {

					//	consume a message.
					//	draw that message on the screen.
					//	end thread.

					private Socket _ephemeral_socket_;
					private final JTextArea jta;

					Handler(Socket s, JTextArea jta) {
						this._ephemeral_socket_ = s;
						this.jta = jta;
					}

					public void run() {
						InputStream is = null;
						try {
							String ret = "";
							is = _ephemeral_socket_.getInputStream();
							int b=0;
							while ((b=is.read())!=-1)
								ret+=(char)b;
							final String ter = ret+"\n";
							SwingUtilities.invokeLater(new Runnable() {
								public void run() {
									jta.append(ter);
//									try {
//										Thread.sleep(2500L);
//									}
//									catch (InterruptedException e) {
//										e.printStackTrace();
//									}
//									String ks = "";
//									for (String key: Enigma.MyPrintStream.threads.keySet()) {
//
//										ks += (key + "\n");
//										StringBuffer sb = Enigma.MyPrintStream.threads.get(key);
//										Enigma.oldOut.println("\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n");
//										Enigma.oldOut.println("\n\n\n\nCAFEBABE\t\t\t"+key+"::\n\n" + sb.toString());
//										sb.setLength(0);
//									}
//									Enigma.oldOut.println("\n\nkeys:\n\n" + ks + "\n\n");
								}
							});
						}
						catch (Exception e) {
							e.printStackTrace();
						}
						finally {
							try {
								is.close();
							}
							catch (Exception e) {
							}
							try {
								_ephemeral_socket_.close();
							}
							catch (Exception e) {
							}
						}
					}
				}

				ListenerLoop(ServerSocket ss, String serverThreadName, JTextArea writeTo) {
					_persistent_server_socket_ = ss;
					tn = serverThreadName;
					jta = writeTo;
					Runtime.getRuntime().addShutdownHook(new Thread() {
						public void run() {
							try {
								_persistent_server_socket_.close();
							}
							catch (Exception e) {
							}
						}
					});
				}

				public void run() {
					try {
						while (true) {
							//	block on the socket and wait for something to appear.
							//	when activity is heard, hand that off to a Handler thread
							//	and wait for another event.
							Socket ephemeralSocket = _persistent_server_socket_.accept();
							Thread t = new Thread(new Handler(ephemeralSocket, jta));
							t.setName(tn);
							t.start();
						}
					}
					catch (Exception e) {
					}
				}

				void drop() {
					try {
						_persistent_server_socket_.close();
					}
					catch (Exception e) {
					}
				}

				@Override
				protected void finalize() {
					drop();
				}
			}

			Server(int port, SSL ssl, JTextArea writeTo, String serverThreadName) {

				try {
					if (ssl == null) {
						ServerSocket ss = ServerSocketFactory.getDefault().createServerSocket(port);
						loop = new ListenerLoop(ss, serverThreadName, writeTo);
					}
					else {
						SSLServerSocketFactory ssf = ssl.context.getServerSocketFactory();
						SSLServerSocket x = (SSLServerSocket)ssf.createServerSocket(port);
						x.setNeedClientAuth(true);
						loop = new ListenerLoop(x, serverThreadName, writeTo);
					}
					loop.setDaemon(true);
					loop.start();
				}
				catch (Exception e) {

					e.printStackTrace();
				}
			}
		}

		static class Client {

			//	this thing is single-use and stateless.

			static void send(String msg, String host, int port, SSL ssl) {
				Socket _cs_ = null;
				try {
					if (ssl == null) {
						_cs_ = SocketFactory.getDefault().createSocket(host, port);
						_cs_.getOutputStream().write(msg.getBytes());
						_cs_.getOutputStream().flush();
					}
					else {
						_cs_ = (SSLSocket)ssl.context.getSocketFactory().createSocket(host, port);
						((SSLSocket)_cs_).setNeedClientAuth(true);
						((SSLSocket)_cs_).setUseClientMode(true);
						_cs_.getOutputStream().write(msg.getBytes());
						_cs_.getOutputStream().flush();
//						X509Certificate[] xca = _cs_.getSession().getPeerCertificateChain();
					}
				}
				catch (Exception e) {
					e.printStackTrace();
				}
				finally {
					try {
						_cs_.close();
					}
					catch (Exception e) {
					}
				}
			}
		}
	}

	@SuppressWarnings("restriction")
	static class Cryptography {

		//	how to create and manipulate the cryptographic entities.
		//	this is hard-wired to use:
		//
		//		bouncycastle (BC) as the provider
		//		MD5WithRSA as the signature algorithm.

		static class Name {

			String cn;
			String ou;
			String oh;
			String el;

			public Name(String cn, String ou, String oh, String el) {
				this.cn = cn;
				this.ou = ou;
				this.oh = oh;
				this.el = el;
			}
			public Name(String[] sa) {
				this(sa[0],sa[1],sa[2],sa[3]);
			}
			public Name() {
			}
			public String toString() {
				return "CN=" + cn + ", OU=" + ou + ", O=" + oh + ", L=" + el;
			}
		}

		static KeyPair createRSAKeyPair(int bits, SecureRandom sr) throws Exception {
			KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC");
			kpg.initialize(bits, sr);
			return kpg.generateKeyPair();
		}

		static X509Certificate createPublicCert(int days, KeyPair kp, Cryptography.Name subject, SecureRandom sr) throws Exception {
			Date from = new Date(Enigma.MS);
			Date to = new Date(Enigma.MS + (days*86400000L));
			sun.security.x509.CertificateValidity interval = new sun.security.x509.CertificateValidity(from, to);
			BigInteger sn = new BigInteger(64, sr);
			sun.security.x509.X500Name owner = new sun.security.x509.X500Name(subject.toString());
			sun.security.x509.AlgorithmId algo = new sun.security.x509.AlgorithmId(sun.security.x509.AlgorithmId.md5WithRSAEncryption_oid);

			sun.security.x509.X509CertInfo info = new sun.security.x509.X509CertInfo();
			info.set(sun.security.x509.X509CertInfo.VALIDITY, interval);
			//	serial number is almost meaningless
			//
			info.set(sun.security.x509.X509CertInfo.SERIAL_NUMBER, new sun.security.x509.CertificateSerialNumber(sn));
			//	a public cert begins as a self-signed entity where the subject == issuer
			//
			info.set(sun.security.x509.X509CertInfo.SUBJECT, new sun.security.x509.CertificateSubjectName(owner));
			info.set(sun.security.x509.X509CertInfo.ISSUER, new sun.security.x509.CertificateIssuerName(owner));
			info.set(sun.security.x509.X509CertInfo.KEY, new sun.security.x509.CertificateX509Key(kp.getPublic()));
			//	use version 3 only
			//
			info.set(sun.security.x509.X509CertInfo.VERSION, new sun.security.x509.CertificateVersion(sun.security.x509.CertificateVersion.V3));
			info.set(sun.security.x509.X509CertInfo.ALGORITHM_ID, new sun.security.x509.CertificateAlgorithmId(algo));

			sun.security.x509.X509CertImpl x509 = new sun.security.x509.X509CertImpl(info);
			x509.sign(kp.getPrivate(), "MD5WithRSA");
			return x509;
		}

		static sun.security.pkcs.PKCS10 createCSR(KeyPair kp, Cryptography.Name subject, SecureRandom sr) throws Exception {

			//	a PKCS#10 is a Certificate Signing Request

//			javax.security.auth.x500.X500Principal jcePrincipal = this.x509.getIssuerX500Principal();
//			org.bouncycastle.asn1.x500.X500Name bcSubject = new org.bouncycastle.asn1.x500.X500Name(jcePrincipal.getName());
//			this.pkcs7s.add(Enigma.Cryptography.BouncyCastle.sign(sr, bcSubject, "MD5WithRSA", this.keypair.getPublic(), issuer));
			sun.security.x509.X500Name x500Name = new sun.security.x509.X500Name(subject.cn, subject.ou, subject.oh, subject.el, "", "");
			sun.security.pkcs.PKCS10 pkcs10 = new sun.security.pkcs.PKCS10(kp.getPublic());
			Signature signature = Signature.getInstance("MD5WithRSA");
			signature.initSign(kp.getPrivate());
			pkcs10.encodeAndSign(x500Name, signature);
			return pkcs10;
		}

		static X509Certificate signCSR(X509Certificate certToSign, KeyStore.PrivateKeyEntry ca, SecureRandom sr) throws Exception {

			//	PKCS#7 is Cryptographic Message Syntax (CMS). these data structures are used to respond to a PKCS#10 request.
			//
			javax.security.auth.x500.X500Principal jcePrincipal = certToSign.getIssuerX500Principal();
			org.bouncycastle.asn1.x500.X500Name bcSubject = new org.bouncycastle.asn1.x500.X500Name(jcePrincipal.getName());

//			org.bouncycastle.asn1.x500.style.BCStrictStyle style = new org.bouncycastle.asn1.x500.style.BCStrictStyle();
			X500Name iss = org.bouncycastle.cert.jcajce.JcaX500NameUtil.getIssuer((X509Certificate)ca.getCertificate());

			BigInteger serial = new BigInteger(64, sr);
			Date notBefore = new Date(Enigma.MS);
			Date notAfter = new Date(Enigma.MS + (2000L * 86400000L));
			SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(certToSign.getPublicKey().getEncoded());

			X509v3CertificateBuilder myCertificateGenerator = new X509v3CertificateBuilder(iss, serial, notBefore, notAfter, bcSubject, keyInfo);
			myCertificateGenerator.addExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(32));
			myCertificateGenerator.addExtension(X509Extensions.AuthorityKeyIdentifier, false, new AuthorityKeyIdentifierStructure((X509Certificate)ca.getCertificate()));
			myCertificateGenerator.addExtension(X509Extensions.SubjectKeyIdentifier, false, new SubjectKeyIdentifierStructure(ca.getCertificate().getPublicKey()));

			//	algos + servPrivateKey = signer
			//
			AlgorithmIdentifier sigAlgId = new DefaultSignatureAlgorithmIdentifierFinder().find("MD5WithRSA");
			AlgorithmIdentifier digAlgId = new DefaultDigestAlgorithmIdentifierFinder().find(sigAlgId);
			AsymmetricKeyParameter foo = PrivateKeyFactory.createKey(ca.getPrivateKey().getEncoded());
			ContentSigner sigGen = new BcRSAContentSignerBuilder(sigAlgId,digAlgId).build(foo);

			//	certGen + signer = certStruct
			//
			X509CertificateHolder holder = myCertificateGenerator.build(sigGen);

			org.bouncycastle.asn1.x509.Certificate eeX509CertificateStructure = holder.toASN1Structure();

			//	factory + struct = cert
			//
			java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509", "BC");

			//	render data from ASN.1 to java.security.cert.X509Certificate
			//
			InputStream is1 = new ByteArrayInputStream(eeX509CertificateStructure.getEncoded());
			java.security.cert.X509Certificate pkcs7 = (java.security.cert.X509Certificate)cf.generateCertificate(is1);
			is1.close();
			return pkcs7;
		}

		static final boolean isValidChain(X509Certificate cert, Set<X509Certificate> trustedRootCerts, Set<X509Certificate> intermediateCerts) {
			try {
				//	it seems there is an 8-deep limit on cert chains... [CA,...,subject].

				// Create the selector that specifies the starting certificate
				X509CertSelector selector = new X509CertSelector();
				selector.setCertificate(cert);

				// Create the trust anchors (set of root CA certificates)
				Set<TrustAnchor> trustAnchors = new HashSet<TrustAnchor>();
				for (X509Certificate trustedRootCert: trustedRootCerts)
					trustAnchors.add(new TrustAnchor(trustedRootCert, null));

				// Configure the PKIX certificate builder algorithm parameters
				PKIXBuilderParameters pkixParams = new PKIXBuilderParameters(trustAnchors, selector);

				// Disable CRL checks (this is done manually as additional step)
				pkixParams.setRevocationEnabled(false);

				// Specify a list of intermediate certificates
				CertStore intermediateCertStore = CertStore.getInstance("Collection", new CollectionCertStoreParameters(intermediateCerts), "BC");
				pkixParams.addCertStore(intermediateCertStore);
				pkixParams.setExplicitPolicyRequired(false);
				pkixParams.setTargetCertConstraints(selector);

				// Build and verify the certification chain
				CertPathBuilder builder = CertPathBuilder.getInstance("PKIX", "BC");
				PKIXCertPathBuilderResult result = (PKIXCertPathBuilderResult)builder.build(pkixParams);
				return true;
			}
			catch (Exception e) {
				e.printStackTrace();
				return false;
			}
		}

		static final String toB64(Key key) {
			return new sun.misc.BASE64Encoder().encode(key.getEncoded());
		}

		static final String toX509B64pem(X509Certificate x509) throws Exception {
			return "-----BEGIN CERTIFICATE-----\n" + new sun.misc.BASE64Encoder().encode(x509.getEncoded()) + "\n-----END CERTIFICATE-----\n";
		}

		static final String toPKCS7B64pem(X509Certificate x509) throws Exception {
			return "-----BEGIN PKCS #7 SIGNED DATA-----\n" + new sun.misc.BASE64Encoder().encode(x509.getEncoded()) + "\n-----END PKCS #7 SIGNED DATA-----\n";
		}

		static final String toPKCS10B64pem(sun.security.pkcs.PKCS10 pkcs10) {
			return "-----BEGIN NEW CERTIFICATE REQUEST-----\n" + new sun.misc.BASE64Encoder().encode(pkcs10.getEncoded()) + "\n-----END NEW CERTIFICATE REQUEST-----\n";
		}

		static final String toX509PrettyPrint(X509Certificate x509) throws Exception {
			CertificateFactory cf = CertificateFactory.getInstance("X.509");
			Certificate cr = cf.generateCertificate(new ByteArrayInputStream (x509.getEncoded()));
			return cr.toString();
		}
	}

	static class GUI {

		static X509 x509 = null;
		static MainFrame mainFrame = null;
		static StoreContents storeContents = null;
		static Talker talker = null;

		@SuppressWarnings("rawtypes")
		static class X509 extends JDialog {
			private static final long serialVersionUID = 406617314591315419L;
			JButton jButton1, jButton2;
			JComboBox jComboBox1, jComboBox2, jComboBox3;
			JLabel jLabel1, jLabel2, jLabel3, jLabel4, jLabel5, jLabel6, jLabel7, jLabel8;
			JTextField jTextField1, jTextField2, jTextField3, jTextField4;

			X509() {
				make();
				events();
				reset();
				pack();
			}

			@SuppressWarnings("unchecked")
			void make() {
				jLabel1 = new JLabel();
				jLabel2 = new JLabel();
				jLabel3 = new JLabel();
				jLabel4 = new JLabel();
				jLabel5 = new JLabel();
				jTextField1 = new JTextField();
				jTextField2 = new JTextField();
				jTextField3 = new JTextField();
				jTextField4 = new JTextField();
				jLabel6 = new JLabel();
				jLabel7 = new JLabel();
				jLabel8 = new JLabel();
				jComboBox1 = new JComboBox();
				jComboBox2 = new JComboBox();
				jComboBox3 = new JComboBox();
				jButton1 = new JButton();
				jButton2 = new JButton();

				jLabel1.setFont(new Font("Dialog", 1, 18));
				jLabel1.setText("Subject DN:");
				jLabel2.setText("CN:");
				jLabel3.setText("OU:");
				jLabel4.setText("O:");
				jLabel5.setText("L:");
				jTextField1.setText("jTextField1");
				jTextField2.setText("jTextField2");
				jTextField3.setText("jTextField3");
				jTextField4.setText("jTextField4");
				jLabel6.setText("key algorithm:");
				jLabel7.setText("key bits:");
				jLabel8.setText("signature algorithm:");
				jComboBox1.setModel(new DefaultComboBoxModel(new String[]{"RSA"}));
				jComboBox2.setModel(new DefaultComboBoxModel(new String[]{"2048","1024","512"}));
				jComboBox3.setModel(new DefaultComboBoxModel(new String[]{"MD5WithRSA"}));
				jButton1.setText("cancel");
				jButton2.setText("create");
				GroupLayout layout = new GroupLayout(getContentPane());
				getContentPane().setLayout(layout);
				layout.setHorizontalGroup(
					layout
					.createParallelGroup(LEADING)
					.addGroup(
						layout
						.createSequentialGroup()
						.addGap(102, 102, 102)
						.addGroup(
							layout
							.createParallelGroup(TRAILING)
							.addComponent(jLabel8)
							.addComponent(jLabel7)
							.addComponent(jLabel6)
							.addComponent(jLabel5)
							.addComponent(jLabel4)
							.addComponent(jLabel3)
							.addComponent(jLabel2)
							.addComponent(jLabel1)
						)
						.addPreferredGap(UNRELATED)
						.addGroup(
							layout
							.createParallelGroup(LEADING)
							.addGroup(
								layout
								.createSequentialGroup()
								.addGap(60, 60, 60)
								.addComponent(jButton1)
								.addGap(40, 40, 40)
								.addComponent(jButton2)
							)
							.addGroup(
								layout
								.createParallelGroup(LEADING, false)
								.addComponent(jTextField1)
								.addComponent(jTextField2)
								.addComponent(jTextField3)
								.addComponent(jTextField4, DEFAULT_SIZE, 295, MAX_VALUE)
							)
							.addComponent(jComboBox1, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
							.addComponent(jComboBox2, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
							.addComponent(jComboBox3, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
						)
					.addContainerGap(128, Short.MAX_VALUE)
					)
				);
				layout.setVerticalGroup(
					layout
					.createParallelGroup(LEADING)
					.addGroup(
						layout
						.createSequentialGroup()
						.addGap(64, 64, 64)
						.addGroup(
							layout
							.createParallelGroup(TRAILING)
							.addComponent(jComboBox3, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
							.addGroup(
								layout
								.createSequentialGroup()
								.addComponent(jLabel1)
								.addGap(25, 25, 25)
								.addGroup(
									layout
									.createParallelGroup(BASELINE)
									.addComponent(jLabel2)
									.addComponent(jTextField1, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
								)
								.addGap(25, 25, 25)
								.addGroup(
									layout
									.createParallelGroup(BASELINE)
									.addComponent(jLabel3)
									.addComponent(jTextField2, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
								)
								.addGap(25, 25, 25)
								.addGroup(
									layout
									.createParallelGroup(BASELINE)
									.addComponent(jLabel4)
									.addComponent(jTextField3, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
								)
								.addGap(25, 25, 25)
								.addGroup(
									layout
									.createParallelGroup(BASELINE)
									.addComponent(jLabel5)
									.addComponent(jTextField4, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
								)
								.addGap(44, 44, 44)
								.addGroup(
									layout
									.createParallelGroup(BASELINE)
									.addComponent(jLabel6)
									.addComponent(jComboBox1, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
								)
								.addGap(25, 25, 25)
								.addGroup(
									layout
									.createParallelGroup(BASELINE)
									.addComponent(jLabel7)
									.addComponent(jComboBox2, PREFERRED_SIZE, DEFAULT_SIZE, PREFERRED_SIZE)
								)
								.addGap(34, 34, 34)
								.addComponent(jLabel8)
							)
						)
						.addPreferredGap(RELATED, 35, MAX_VALUE)
						.addGroup(
							layout
							.createParallelGroup(BASELINE)
							.addComponent(jButton1)
							.addComponent(jButton2)
						)
						.addGap(90, 90, 90)
					)
				);
			}

			void events() {
				jButton1.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						try {
							GUI.x509.dispose();
						}
						catch (Exception ee) {
							ee.printStackTrace();
						}
					}
				});

				jButton2.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						SwingUtilities.invokeLater(new Runnable() {
							public void run() {
								try {
									Enigma.subject[0] = new Enigma.Cryptography.Name();
									Enigma.subject[0].cn = Enigma.GUI.x509.getCN();
									Enigma.subject[0].ou = Enigma.GUI.x509.getOU();
									Enigma.subject[0].oh = Enigma.GUI.x509.getO();
									Enigma.subject[0].el = Enigma.GUI.x509.getL();
									Enigma.subjectKP[0] = Enigma.Cryptography.createRSAKeyPair(Integer.parseInt(Enigma.GUI.x509.getKeyBits()), Enigma.SR);
									Enigma.subjectPubCert[0] = Enigma.Cryptography.createPublicCert(1000, Enigma.subjectKP[0], Enigma.subject[0], Enigma.SR);
									Enigma.GUI.mainFrame.jTextArea1.setText(Enigma.Cryptography.toX509PrettyPrint(Enigma.subjectPubCert[0]));
									Enigma.GUI.x509.dispose();
								}
								catch (Exception e) {
									e.printStackTrace();
								}
							}
						});
					}
				});
			}

			void reset() {
				jTextField1.setText("f28431c1-0f25-47a3-96b3-54c58b00161c/10562468");
				jTextField2.setText("bsg105");
				jTextField3.setText("ACME");
				jTextField4.setText("US");
			}

			String getCN() {
				return jTextField1.getText();
			}
			String getOU() {
				return jTextField2.getText();
			}
			String getO() {
				return jTextField3.getText();
			}
			String getL() {
				return jTextField4.getText();
			}
			String getKeyAlgorithm() {
				return (String)jComboBox1.getSelectedItem();
			}
			String getKeyBits() {
				return (String)jComboBox2.getSelectedItem();
			}
			String getSignatureAlgorithm() {
				return (String)jComboBox3.getSelectedItem();
			}
		}

		static class StoreContents extends JDialog {

			private static final long serialVersionUID = -4441239359831419372L;
			JButton jButton1;
			JLabel jLabel1, jLabel2, jLabel3, jLabel4;
			JScrollPane jScrollPane1, jScrollPane2, jScrollPane3, jScrollPane4;
			JTextArea jTextArea1, jTextArea2, jTextArea3, jTextArea4;

			StoreContents() {
				make();
				events();
				populate();
				pack();
			}

			void make() {
				jScrollPane1 = new JScrollPane();
				jTextArea1 = new JTextArea();
				jButton1 = new JButton();
				jScrollPane2 = new JScrollPane();
				jTextArea2 = new JTextArea();
				jScrollPane3 = new JScrollPane();
				jTextArea3 = new JTextArea();
				jScrollPane4 = new JScrollPane();
				jTextArea4 = new JTextArea();
				jLabel1 = new JLabel();
				jLabel2 = new JLabel();
				jLabel3 = new JLabel();
				jLabel4 = new JLabel();

				jButton1.setText("close");
				jTextArea1.setColumns(20);
				jTextArea1.setRows(8);
				jTextArea1.setFont(new Font(MONOSPACED, 0, 14));
				jScrollPane1.setViewportView(jTextArea1);
				jTextArea2.setColumns(20);
				jTextArea2.setRows(8);
				jTextArea2.setFont(new Font(MONOSPACED, 0, 14));
				jScrollPane2.setViewportView(jTextArea2);
				jTextArea3.setColumns(20);
				jTextArea3.setRows(8);
				jTextArea3.setFont(new Font(MONOSPACED, 0, 14));
				jScrollPane3.setViewportView(jTextArea3);
				jTextArea4.setColumns(20);
				jTextArea4.setRows(8);
				jTextArea4.setFont(new Font(MONOSPACED, 0, 14));
				jScrollPane4.setViewportView(jTextArea4);
				jLabel1.setText("subject keystore");
				jLabel2.setText("subject truststore");
				jLabel3.setText("issuer keystore");
				jLabel4.setText("issuer truststore");

				GroupLayout layout = new GroupLayout(getContentPane());
				getContentPane().setLayout(layout);
				layout.setHorizontalGroup(
					layout
					.createParallelGroup(LEADING)
					.addGroup(
						TRAILING,
						layout
						.createSequentialGroup()
						.addContainerGap(24, MAX_VALUE)
						.addGroup(
							layout
							.createParallelGroup(TRAILING)
							.addComponent(jLabel4)
							.addComponent(jLabel1)
							.addComponent(jLabel2)
							.addComponent(jLabel3)
						)
						.addPreferredGap(RELATED)
						.addGroup(
							layout
							.createParallelGroup(LEADING, false)
							.addGroup(
								TRAILING,
								layout
								.createSequentialGroup()
								.addComponent(jButton1)
								.addGap(422, 422, 422)
							)
							.addGroup(
								layout
								.createSequentialGroup()
								.addComponent(jScrollPane1, DEFAULT_SIZE, 773, MAX_VALUE)
								.addContainerGap()
							)
							.addGroup(
								TRAILING,
								layout
								.createSequentialGroup()
								.addGroup(
									layout
									.createParallelGroup(TRAILING)
									.addComponent(jScrollPane4, LEADING)
									.addComponent(jScrollPane3, LEADING)
									.addComponent(jScrollPane2)
								)
								.addContainerGap()
							)
						)
					)
				);
				layout.setVerticalGroup(
					layout
					.createParallelGroup(LEADING)
					.addGroup(
						layout
						.createSequentialGroup()
						.addGroup(
							layout
							.createParallelGroup(LEADING)
							.addGroup(
								layout
								.createSequentialGroup()
								.addContainerGap()
								.addComponent(jScrollPane1, PREFERRED_SIZE, 92, PREFERRED_SIZE)
							)
							.addGroup(
								layout
								.createSequentialGroup()
								.addGap(50, 50, 50)
								.addComponent(jLabel1)
							)
						)
						.addGroup(
							layout
							.createParallelGroup(LEADING)
							.addGroup(
								layout
								.createSequentialGroup()
								.addPreferredGap(UNRELATED)
								.addComponent(jScrollPane2, PREFERRED_SIZE, 100, PREFERRED_SIZE)
							)
							.addGroup(
								layout
								.createSequentialGroup()
								.addGap(50, 50, 50)
								.addComponent(jLabel2)
							)
						)
						.addGroup(
							layout
							.createParallelGroup(LEADING)
							.addGroup(
								layout
								.createSequentialGroup()
								.addGap(18, 18, 18)
								.addComponent(jScrollPane3, PREFERRED_SIZE, 100, PREFERRED_SIZE)
							)
							.addGroup(
								layout
								.createSequentialGroup()
								.addGap(50, 50, 50)
								.addComponent(jLabel3)
							)
						)
						.addGroup(
							layout
							.createParallelGroup(LEADING)
							.addGroup(
								layout
								.createSequentialGroup()
								.addPreferredGap(UNRELATED)
								.addComponent(jScrollPane4, PREFERRED_SIZE, 100, PREFERRED_SIZE)
							)
							.addGroup(
								layout
								.createSequentialGroup()
								.addGap(50, 50, 50)
								.addComponent(jLabel4)
							)
						)
						.addGap(150, 150, 150)
						.addComponent(jButton1)
						.addContainerGap(DEFAULT_SIZE, MAX_VALUE)
					)
				);
			}

			void events() {
				jButton1.addActionListener(new ActionListener() {
					public void actionPerformed (ActionEvent e) {
						try {
							Enigma.GUI.storeContents.dispose();
						}
						catch (Exception ee) {
							ee.printStackTrace();
						}
					}
				});
			}

			void populate() {
				try {
					String s = "";
					KeyStore.PrivateKeyEntry pke = Enigma.subjectKeyStore[0].getPrivateKeyEntry("sKeyAlias");
					for (Certificate x: pke.getCertificateChain()) {
						s += Enigma.Cryptography.toX509PrettyPrint((X509Certificate)x);
						s += "\n\n\n\n\n";
					}
					jTextArea1.setText(s);

					s = "";
					KeyStore.TrustedCertificateEntry tce = Enigma.subjectTrustStore[0].getTrustedCertificateEntry("sTrustAlias");
					s += Enigma.Cryptography.toX509PrettyPrint((X509Certificate)tce.getTrustedCertificate());
					s += "\n\n\n\n\n";
					jTextArea2.setText(s);

					s = "";
					pke = Enigma.issuerKeyStore[0].getPrivateKeyEntry("iKeyAlias");
					for (Certificate x: pke.getCertificateChain()) {
						s += Enigma.Cryptography.toX509PrettyPrint((X509Certificate)x);
						s += "\n\n\n\n\n";
					}
					jTextArea3.setText(s);

					s = "";
					tce = Enigma.issuerTrustStore[0].getTrustedCertificateEntry("iTrustAlias");
					s += Enigma.Cryptography.toX509PrettyPrint((X509Certificate)tce.getTrustedCertificate());
					s += "\n\n\n\n\n";
					tce = Enigma.issuerTrustStore[0].getTrustedCertificateEntry("iTrustAliasz");
					s += Enigma.Cryptography.toX509PrettyPrint((X509Certificate)tce.getTrustedCertificate());
					s += "\n\n\n\n\n";
					jTextArea4.setText(s);

					jTextArea1.setCaretPosition(0);
					jTextArea2.setCaretPosition(0);
					jTextArea3.setCaretPosition(0);
					jTextArea4.setCaretPosition(0);
				}
				catch (Exception e) {
					e.printStackTrace();
				}
			}
		}

		static class Talker extends JDialog {

			//	this device uses two-way authentication.
			//	party A offers pubCert A and expects party B to offer pubCert B.
			//	party B offers pubCert B and expects party A to offer pubCert A.
			//	party A looks to match anything in it's truststore to the pubCert offered by party B.
			//	party B looks to match anything in it's truststore to the pubCert offered by party A.
			//	
			//	all of these entities are in their respective key/trust stores
			//	prior to attempting the conversation.
			//	
			//	             -party A-                    -party B-
			//	  keyStore:  pubCert A                    pubCert B
			//	trustStore:  pubCert B                    pubCert A

			private static final long serialVersionUID = 337504744512532173L;
			JButton jButton1, jButton2, jButton3;
			JLabel jLabel1, jLabel2, jLabel3, jLabel4;
			JScrollPane jScrollPane1, jScrollPane2;
			JTextArea jTextArea1, jTextArea2;
			JTextField jTextField1, jTextField2;

			Talker() {
				make();
				events();
				initServers();
				pack();
			}

			void make() {
				jScrollPane1 = new JScrollPane();
				jTextArea1 = new JTextArea();
				jScrollPane2 = new JScrollPane();
				jTextArea2 = new JTextArea();
				jTextField1 = new JTextField();
				jTextField2 = new JTextField();
				jButton1 = new JButton();
				jButton2 = new JButton();
				jButton3 = new JButton();
				jLabel1 = new JLabel();
				jLabel2 = new JLabel();
				jLabel3 = new JLabel();
				jLabel4 = new JLabel();

				jTextArea1.setColumns(20);
				jTextArea1.setRows(5);
				jScrollPane1.setViewportView(jTextArea1);

				jTextArea2.setColumns(20);
				jTextArea2.setRows(5);
				jScrollPane2.setViewportView(jTextArea2);
				jTextField1.setText("");
				jTextField2.setText("");
				jButton1.setText("send");
				jButton2.setText("send");
				jButton3.setText("cancel");
				jLabel1.setText("Subject Data Received");
				jLabel2.setText("Subject Data to Send");
				jLabel3.setText("Server Data Received");
				jLabel4.setText("Server Data to Send");

				GroupLayout layout = new GroupLayout(getContentPane());
				getContentPane().setLayout(layout);
				layout.setHorizontalGroup(
					layout
					.createParallelGroup(LEADING)
					.addGroup(
						layout
						.createSequentialGroup()
						.addContainerGap(507, MAX_VALUE)
						.addComponent(jButton3)
						.addGap(414, 414, 414)
					)
					.addGroup(
						GroupLayout.Alignment.TRAILING,
						layout
						.createSequentialGroup()
						.addGap(112, 112, 112)
						.addGroup(
							layout
							.createParallelGroup(GroupLayout.Alignment.TRAILING)
							.addComponent(jLabel2)
							.addComponent(jLabel1)
							.addComponent(jLabel3)
							.addComponent(jLabel4)
						)
						.addPreferredGap(RELATED, DEFAULT_SIZE, MAX_VALUE)
						.addGroup(
							layout
							.createParallelGroup(LEADING)
							.addGroup(
								layout
								.createParallelGroup(TRAILING, false)
								.addGroup(
									layout
									.createSequentialGroup()
									.addComponent(jTextField1, PREFERRED_SIZE, 388, PREFERRED_SIZE)
									.addPreferredGap(RELATED, 22, MAX_VALUE)
									.addComponent(jButton1)
								)
								.addComponent(jScrollPane2)
								.addComponent(jScrollPane1)
							)
							.addGroup(
								layout
								.createSequentialGroup()
								.addComponent(jTextField2, PREFERRED_SIZE, 390, PREFERRED_SIZE)
								.addGap(18, 18, 18)
								.addComponent(jButton2)
							)
						)
						.addGap(203, 203, 203)
					)
				);
				layout.setVerticalGroup(
					layout
					.createParallelGroup(LEADING)
					.addGroup(
						layout
						.createSequentialGroup()
						.addGroup(
							layout
							.createParallelGroup(LEADING)
							.addGroup(
								layout
								.createSequentialGroup()
								.addGap(42, 42, 42)
								.addComponent(jScrollPane1, PREFERRED_SIZE, 139, PREFERRED_SIZE)
							)
							.addGroup(
								layout
								.createSequentialGroup()
								.addGap(103, 103, 103)
								.addComponent(jLabel1)
							)
						)
						.addGap(18, 18, 18)
						.addGroup(
							layout
							.createParallelGroup(TRAILING)
							.addComponent(jButton1)
							.addGroup(
								layout
								.createParallelGroup(BASELINE)
								.addComponent(jTextField1, PREFERRED_SIZE, 25, PREFERRED_SIZE)
								.addComponent(jLabel2)
							)
						)
						.addGroup(
							layout
							.createParallelGroup(LEADING)
							.addGroup(
								layout
								.createSequentialGroup()
								.addGap(50, 50, 50)
								.addComponent(jScrollPane2, PREFERRED_SIZE, 137, PREFERRED_SIZE)
								.addGap(18, 18, 18)
							)
							.addGroup(
								TRAILING,
								layout
								.createSequentialGroup()
								.addPreferredGap(RELATED)
								.addComponent(jLabel3)
								.addGap(72, 72, 72)
							)
						)
						.addGroup(
							layout
							.createParallelGroup(LEADING, false)
							.addComponent(jButton2, DEFAULT_SIZE, DEFAULT_SIZE, MAX_VALUE)
							.addGroup(
								layout
								.createParallelGroup(BASELINE)
								.addComponent(jTextField2)
								.addComponent(jLabel4)
							)
						)
						.addGap(47, 47, 47)
						.addComponent(jButton3)
						.addContainerGap(61, MAX_VALUE)
					)
				);
			}

			void events() {
				jButton1.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						SwingUtilities.invokeLater(new Runnable() {
							public void run() {
								try {
									String txt = GUI.talker.jTextField1.getText();
									Enigma.Sckts.Client.send(txt, (String)Enigma.talkerEndpoints[1][0], (Integer)Enigma.talkerEndpoints[1][1], (SSL)Enigma.talkerEndpoints[0][2]);
									GUI.talker.jTextField1.grabFocus();
									GUI.talker.jTextField1.setText("");
								}
								catch (Exception e) {
									e.printStackTrace();
								}
							}
						});
					}
				});
				jButton2.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						SwingUtilities.invokeLater(new Runnable() {
							public void run() {
								try {
									String txt = GUI.talker.jTextField2.getText();
									Enigma.Sckts.Client.send(txt, (String)Enigma.talkerEndpoints[0][0], (Integer)Enigma.talkerEndpoints[0][1], (SSL)Enigma.talkerEndpoints[1][2]);
									GUI.talker.jTextField2.grabFocus();
									GUI.talker.jTextField2.setText("");
								}
								catch (Exception e) {
									e.printStackTrace();
								}
							}
						});
					}
				});
				jButton3.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						try {
							GUI.talker.hide();
						}
						catch (Exception ee) {
							ee.printStackTrace();
						}
					}
				});
			}

			void initServers() {
				try {
					Enigma.talkerEndpoints[0][2] = new SSL(Enigma.subjectKeyStore[0].k, Enigma.subjectTrustStore[0].k);
					Enigma.talkerEndpoints[1][2] = new SSL(Enigma.issuerKeyStore[0].k,  Enigma.issuerTrustStore[0].k);
				}
				catch (Exception e) {
					e.printStackTrace();
				}
				new Sckts.Server((Integer)Enigma.talkerEndpoints[0][1], (SSL)Enigma.talkerEndpoints[0][2], jTextArea1, "upperServer");
				new Sckts.Server((Integer)Enigma.talkerEndpoints[1][1], (SSL)Enigma.talkerEndpoints[1][2], jTextArea2, "lowerServer");
			}
		}

		static class MainFrame extends JFrame {

			private static final long serialVersionUID = -8988328579216924135L;
			JButton showCreateX509, addToKeyStore, createCSR, getSignedCert, addToSubjectKeyStore, showStores;
			JScrollPane jScrollPane1, jScrollPane2, jScrollPane3;
			JTextArea jTextArea1, jTextArea2, jTextArea3;
			JMenu menu;
			JMenuItem menuClear;

			MainFrame() {
				make();
				events();
				pack();
			}

			void make() {
				showCreateX509 = new JButton();
				addToKeyStore = new JButton();
				createCSR = new JButton();
				getSignedCert = new JButton();
				addToSubjectKeyStore = new JButton();
				jScrollPane1 = new JScrollPane();
				jTextArea1 = new JTextArea();
				jTextArea1.setFont(new Font(MONOSPACED, 0, 14));
				jScrollPane2 = new JScrollPane();
				jTextArea2 = new JTextArea();
				jTextArea2.setFont(new Font(MONOSPACED, 0, 14));
				jScrollPane3 = new JScrollPane();
				jTextArea3 = new JTextArea();
				jTextArea3.setFont(new Font(MONOSPACED, 0, 14));
				showStores = new JButton();
				menu = new JMenu(" Talker");
				menuClear = new JMenuItem("show");

				showCreateX509.setText("Create X509");
				addToKeyStore.setText("Add to Keystore");
				createCSR.setText("Create CSR");
				getSignedCert.setText("Send CSR");
				addToSubjectKeyStore.setText("Update Keystore");
				jTextArea1.setColumns(20);
				jTextArea1.setRows(5);
				jScrollPane1.setViewportView(jTextArea1);
				jTextArea2.setColumns(20);
				jTextArea2.setRows(5);
				jScrollPane2.setViewportView(jTextArea2);
				jTextArea3.setColumns(20);
				jTextArea3.setRows(5);
				jScrollPane3.setViewportView(jTextArea3);
				showStores.setText("Show Keystore");

				GroupLayout layout = new GroupLayout(getContentPane());
				getContentPane().setLayout(layout);
				layout.setHorizontalGroup(
					layout
					.createParallelGroup(LEADING)
					.addGroup(
						layout
						.createSequentialGroup()
						.addGap(70, 70, 70)
						.addGroup(
							layout
							.createParallelGroup(LEADING, false)
							.addComponent(addToSubjectKeyStore, DEFAULT_SIZE, DEFAULT_SIZE, MAX_VALUE)
							.addComponent(getSignedCert, DEFAULT_SIZE, DEFAULT_SIZE, MAX_VALUE)
							.addComponent(createCSR, DEFAULT_SIZE, DEFAULT_SIZE, MAX_VALUE)
							.addComponent(addToKeyStore, DEFAULT_SIZE, DEFAULT_SIZE, MAX_VALUE)
							.addComponent(showCreateX509, DEFAULT_SIZE, DEFAULT_SIZE, MAX_VALUE)
							.addComponent(showStores, DEFAULT_SIZE, DEFAULT_SIZE, MAX_VALUE)
						)
						.addGap(66, 66, 66)
						.addGroup(
							layout
							.createParallelGroup(LEADING)
							.addGroup(
								layout
								.createParallelGroup(TRAILING)
								.addComponent(jScrollPane2, PREFERRED_SIZE, 510, PREFERRED_SIZE)
								.addComponent(jScrollPane1, PREFERRED_SIZE, 510, PREFERRED_SIZE)
							)
							.addComponent(jScrollPane3, TRAILING, PREFERRED_SIZE, 510, PREFERRED_SIZE)
						)
						.addContainerGap(166, MAX_VALUE)
					)
				);
				layout.setVerticalGroup(
					layout
					.createParallelGroup(LEADING)
					.addGroup(
						layout
						.createSequentialGroup()
						.addGap(72, 72, 72)
						.addGroup(
							layout
							.createParallelGroup(TRAILING, false)
							.addComponent(jScrollPane1, PREFERRED_SIZE, 131, PREFERRED_SIZE)
							.addGroup(
								layout
								.createSequentialGroup()
								.addComponent(showCreateX509)
								.addPreferredGap(RELATED, DEFAULT_SIZE, MAX_VALUE)
								.addComponent(addToKeyStore)
							)
						)
						.addGap(64, 64, 64)
						.addGroup(
							layout
							.createParallelGroup(TRAILING, false)
							.addGroup(
								layout
								.createSequentialGroup()
								.addComponent(createCSR)
								.addPreferredGap(RELATED, DEFAULT_SIZE, MAX_VALUE)
								.addComponent(getSignedCert)
							)
							.addComponent(jScrollPane2, PREFERRED_SIZE, 132, PREFERRED_SIZE)
						)
						.addGap(75, 75, 75)
						.addGroup(
							layout
							.createParallelGroup(LEADING, false)
							.addGroup(
								layout
								.createSequentialGroup()
								.addComponent(addToSubjectKeyStore)
								.addPreferredGap(RELATED, DEFAULT_SIZE, MAX_VALUE)
								.addComponent(showStores)
							)
							.addComponent(jScrollPane3, PREFERRED_SIZE, 124, PREFERRED_SIZE)
						)
						.addContainerGap(165, MAX_VALUE)
					)
				);
				menu.add(menuClear);
				JMenuBar jmb = new JMenuBar();
				jmb.add(menu);
				setJMenuBar(jmb);
			}

			void events() {
				showCreateX509.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						try {
							GUI.x509 = new GUI.X509();
							GUI.x509.show();
						}
						catch (Exception ee) {
							ee.printStackTrace();
						}
					}
				});
				addToKeyStore.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						SwingUtilities.invokeLater(new Runnable() {
							public void run() {
								try {
									Enigma.subjectKeyStore[0].addPrivateKeyEntry("sKeyAlias", Enigma.subjectKP[0].getPrivate(), new Certificate[]{Enigma.subjectPubCert[0]});
								}
								catch (Exception e) {
									e.printStackTrace();
								}
							}
						});
					}
				});
				createCSR.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						SwingUtilities.invokeLater(new Runnable() {
							public void run() {
								try {
									Enigma.subjectPKCS10[0] = Enigma.Cryptography.createCSR(Enigma.subjectKP[0], Enigma.subject[0], Enigma.SR);
									Enigma.GUI.mainFrame.jTextArea2.setText(Enigma.Cryptography.toPKCS10B64pem(Enigma.subjectPKCS10[0]));
								}
								catch (Exception e) {
									e.printStackTrace();
								}
							}
						});
					}
				});
				getSignedCert.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						SwingUtilities.invokeLater(new Runnable() {
							public void run() {
								try {
									Enigma.subjectSignedPubCert[0] = Enigma.Cryptography.signCSR (Enigma.subjectPubCert[0], Enigma.issuerKeyStore[0].getPrivateKeyEntry("iKeyAlias"), Enigma.SR);
									Enigma.issuerTrustStore[0].addTrustedCertificateEntry("iTrustAlias", Enigma.subjectPubCert[0]);
									Enigma.GUI.mainFrame.jTextArea3.setText(Enigma.Cryptography.toX509PrettyPrint(Enigma.subjectSignedPubCert[0]));
								}
								catch (Exception e) {
									e.printStackTrace();
								}
							}
						});
					}
				});
				addToSubjectKeyStore.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						SwingUtilities.invokeLater(new Runnable() {
							public void run() {
								try {
									Enigma.subjectSignedPubCert[0] = Enigma.Cryptography.signCSR (Enigma.subjectPubCert[0], Enigma.issuerKeyStore[0].getPrivateKeyEntry("iKeyAlias"), Enigma.SR);
									Enigma.subjectKeyStore[0].addPrivateKeyEntry("sKeyAlias", Enigma.subjectKP[0].getPrivate(), new Certificate[]{Enigma.subjectPubCert[0], Enigma.subjectSignedPubCert[0]});
									Enigma.issuerTrustStore[0].addTrustedCertificateEntry("iTrustAliasz", Enigma.subjectSignedPubCert[0]);
								}
								catch (Exception e) {
									e.printStackTrace();
								}
							}
						});
					}
				});
				showStores.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						try {
							Enigma.GUI.storeContents = new Enigma.GUI.StoreContents();
							storeContents.show();
						}
						catch (Exception ee) {
							ee.printStackTrace();
						}
					}
				});
				menuClear.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent e) {
						GUI.talker = new GUI.Talker();
						GUI.talker.show();
					}
				});
			}
		}

		void show() throws Exception {
			GUI.mainFrame = new GUI.MainFrame();
			GUI.mainFrame.addWindowListener(new WindowAdapter() {
				public void windowClosing(WindowEvent e) {
					Window w = e.getWindow();
					w.setVisible(false);
					w.dispose();
				}
			});
			GUI.mainFrame.setVisible(true);
		}
	}

	static class MyPrintStream extends PrintStream {

		//	this captures the System.out stream and sorts
		//	content by thread. this is not used now but you
		//	can engage it to see what the SSL/TLS layer
		//	does at runtime.
		//
		//	OR
		//
		//	add this argument to the jvm invocation:
		//
		//		-Djavax.net.debug=ssl
		//

		public MyPrintStream(File fileName) throws FileNotFoundException {
			super(fileName);
		}
		public MyPrintStream(File fileName, String csn) throws FileNotFoundException, UnsupportedEncodingException {
			super(fileName, csn);
		}
		public MyPrintStream(OutputStream out) {
			super(out);
		}
		public MyPrintStream(OutputStream out, boolean autoFlush) {
			super(out, autoFlush);
		}
		public MyPrintStream(OutputStream out, boolean autoFlush, String encoding) throws UnsupportedEncodingException {
			super(out, autoFlush, encoding);
		}
		public MyPrintStream(String fileName) throws FileNotFoundException {
			super(fileName);
		}
		public MyPrintStream(String fileName, String csn) throws FileNotFoundException, UnsupportedEncodingException {
			super(fileName, csn);
		}

		static final Map<String,StringBuffer> threads = new TreeMap<String,StringBuffer>();

		@Override
		public void write(int b) {
			super.write(b);
		}

		@Override
		public void write(byte[] buf, int off, int len) {
			super.write(buf, off, len);
			try {
				Thread.sleep(10L);
			}
			catch (InterruptedException e) {
				e.printStackTrace();
			}
			String key = Thread.currentThread().getName();
			StringBuffer sb = threads.get(key);
			if (sb == null) {
				sb = new StringBuffer();
				threads.put(key, sb);
			}
			for (int i=off; i<off+len; i++) {
//				if (buf[i] < 0)
					System.exit(-1);
//				if (buf[i] == 0x20)
					buf[i]=0x2a;
			}
			char[] ca = new char[len];
			for (int i=off, j=0; i<off+len; i++,j++)
				ca[j] = (char)buf[i];
			String s = new String(ca);
			sb.append(s);
		}
	}

	public static void main(String[] argv) {
		try {
			Enigma.issuerKeyStore[0] = new WrappedKeyStore();
			Enigma.issuerKeyStore[0].create();
			Enigma.issuerTrustStore[0] = new WrappedKeyStore();
			Enigma.issuerTrustStore[0].create();
			Enigma.subjectKeyStore[0] = new WrappedKeyStore();
			Enigma.subjectKeyStore[0].create();
			Enigma.subjectTrustStore[0] = new WrappedKeyStore();
			Enigma.subjectTrustStore[0].create();

			Enigma.issuerKP[0] = Enigma.Cryptography.createRSAKeyPair(1<<11, Enigma.SR);
			Enigma.issuer[0] = new Enigma.Cryptography.Name(new String[]{"yoyodyne.com", "yyd", "Atl", "US"});
			Enigma.issuerPubCert[0] = Enigma.Cryptography.createPublicCert(3000, Enigma.issuerKP[0], Enigma.issuer[0], Enigma.SR);

			Enigma.issuerKeyStore[0].addPrivateKeyEntry("iKeyAlias", Enigma.issuerKP[0].getPrivate(), new Certificate[]{Enigma.issuerPubCert[0]});
			Enigma.subjectTrustStore[0].addTrustedCertificateEntry("sTrustAlias", Enigma.issuerPubCert[0]);

			// if these are uncommented it demonstrates a failure.
//			KeyPair kp = Enigma.Cryptography.createRSAKeyPair(1<<11, Enigma.SR);
//			X509Certificate pub = Enigma.Cryptography.createPublicCert(1000, kp, Enigma.issuer[0], Enigma.SR);
//			Enigma.subjectTrustStore[0].addTrustedCertificateEntry("sTrustAlias", pub);

			new Enigma.GUI().show();
		}
		catch (Exception e) {
			e.printStackTrace();
		}
	}

	static final byte[] alphabet = new byte[62];
	static {
		for (byte i= 0, j='0'; j<='9'; alphabet[i++]=j++);
		for (byte i=10, j='A'; j<='Z'; alphabet[i++]=j++);
		for (byte i=36, j='a'; j<='z'; alphabet[i++]=j++);
	}
	static final byte[] fillRandom(byte[] ba, int start, int offset, SecureRandom sr) {
		for (int i=start; i<start+offset; ba[i++]=alphabet[sr.nextInt(alphabet.length)]);
		return ba;
	}
	static final char[] fillRandom(char[] ca, int start, int offset, SecureRandom sr) {
		for (int i=start; i<start+offset; ca[i++]=(char)alphabet[sr.nextInt(alphabet.length)]);
		return ca;
	}
	@SuppressWarnings("restriction")
	static final String getRandomB64() {
		return new sun.misc.BASE64Encoder().encode(fillRandom(new byte[12], 0, 12, Enigma.SR));
	}
	static final String getRandomName() {
		return new String(fillRandom(new char[16], 0, 16, Enigma.SR));
	}
	static final void listProviders() throws Exception {
		System.out.println("\nSystem.getProperties():\n\n");
		Enumeration<?> enm = System.getProperties().keys();
		while (enm.hasMoreElements()) {
			String key = (String)enm.nextElement();
			System.out.println(key + "\t\t" + System.getProperty(key));
		}
		System.out.println("\n\n\nSecurity.getProviders():\n\n");
		for (Provider p: Security.getProviders()) {
			System.out.println(p.getName());
			System.out.println(p.getInfo());
			System.out.println("");
		}
//		KeyStore k = KeyStore.getInstance("JKS");
//		Provider p = k.getProvider();
//		System.out.println(p.getName());
//		System.out.println(p.getInfo());

		System.out.println("\n\n\nBC.getServices():\n\n");
		Provider pr = KeyPairGenerator.getInstance("RSA", "BC").getProvider();
		for (Service ser: pr.getServices())
			System.out.println("\t\t" + ser.getAlgorithm());

		System.out.println("\n\n\nBC.getInfo():\n\n");
		System.out.println(pr.getInfo());

		System.out.println("\n\n\nBC.propertyNames():\n\n");
		enm = pr.propertyNames();
		TreeSet<String> ts = new TreeSet<String>();
		while (enm.hasMoreElements())
			ts.add(enm.nextElement().toString());
		for (String s: ts)
			System.out.println(s);
	}
}
