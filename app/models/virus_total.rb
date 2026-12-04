class VirusTotal
  include Mongoid::Document
  include Mongoid::Timestamps

  field :data, type: Hash

  has_many :ip_data,       foreign_key: :scan_id, class_name: "IpData"
  has_many :subdomain_data, foreign_key: :scan_id, class_name: "SubdomainData"
  has_many :url_data,      foreign_key: :scan_id, class_name: "UrlData"
  has_many :file_data,     foreign_key: :scan_id, class_name: "FileData"
end
